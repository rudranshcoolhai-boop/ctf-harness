#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx

from tools.blackboard import compact_blackboard_summary, load_state
from tools.models import ModelProfile, resolve_profile
from tools.transcript_edit import safe_prune

MAX_BASH_INLINE = 16384

CHAT_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "bash",
            "description": "Run a bash command in the challenge workspace (can invoke tools.worker, tools.web_ctl, tools.re_ctl, tools.tmux_ctl, tools.verify_stage).",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "timeout_s": {"type": "integer", "default": 120},
                },
                "required": ["command"],
            },
        },
    }
]


def _run_bash(work_dir: Path, command: str, timeout_s: int) -> str:
    try:
        proc = subprocess.run(
            ["bash", "-lc", command],
            cwd=work_dir,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        out = f"exit_code={proc.returncode}\n{proc.stdout}"
        if proc.stderr:
            out += f"\n[stderr]\n{proc.stderr}"
    except subprocess.TimeoutExpired:
        out = f"exit_code=124\nCommand timed out after {timeout_s}s"

    if len(out.encode("utf-8", errors="replace")) > MAX_BASH_INLINE:
        log_dir = work_dir / "artifacts"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / f"chat_bash_{int(time.time())}.log"
        log_path.write_text(out, encoding="utf-8")
        lines = out.splitlines()
        out = (
            f"[output capped -> {log_path} ({len(lines)} lines)]\n"
            + "\n".join(lines[:30])
            + "\n...\n"
            + "\n".join(lines[-30:])
        )
    return out


def _call_model(client: httpx.Client, prof: ModelProfile, messages: list[dict[str, Any]]) -> tuple[dict[str, Any], int]:
    payload: dict[str, Any] = {
        "model": prof.resolved_model(),
        "messages": messages,
        "tools": CHAT_TOOLS,
        "tool_choice": "auto",
    }
    if prof.reasoning_effort:
        payload["reasoning_effort"] = prof.reasoning_effort
    if prof.temperature is not None:
        payload["temperature"] = prof.temperature
    if prof.top_p is not None:
        payload["top_p"] = prof.top_p

    resp = client.post(
        f"{prof.resolved_base_url()}/chat/completions",
        headers={"Authorization": f"Bearer {prof.resolved_api_key()}", "Content-Type": "application/json"},
        json=payload,
    )
    resp.raise_for_status()
    data = resp.json()
    tokens = int((data.get("usage") or {}).get("total_tokens", 0))
    return data["choices"][0]["message"], tokens


def run_autonomous(
    work_dir: Path,
    prof_name: str,
    prof: ModelProfile,
    goal: str,
    max_turns: int = 25,
    system_prompt: str = "",
) -> dict[str, Any]:
    """Hands-free DO-NOT-STOP autonomous loop: plans, delegates, verifies, and pivots until solved or blocked."""
    work_dir = work_dir.resolve()
    transcript_path = work_dir / "artifacts" / "auto_transcript.json"
    transcript_path.parent.mkdir(parents=True, exist_ok=True)

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": f"{system_prompt}\n\nCurrent Blackboard:\n{compact_blackboard_summary(work_dir)}"},
        {
            "role": "user",
            "content": (
                f"AUTONOMOUS MODE (authorized CTF / lab target). Goal: {goal}\n"
                "Decide your own plan, tools, and skills from state.json. Do NOT stop to ask permission mid-run. "
                "Verify each milestone via python3 -m tools.verify_stage run, and finish ONLY by outputting "
                "[SOLVED] (after verified proof) or [BLOCKED] with exact diagnostics."
            ),
        },
    ]
    total_tokens = 0
    turns = 0
    last_text = ""

    with httpx.Client(timeout=240.0) as client:
        while turns < max_turns:
            turns += 1
            msg, tok = _call_model(client, prof, messages)
            total_tokens += tok
            messages.append(msg)
            transcript_path.write_text(json.dumps(messages, indent=2), encoding="utf-8")

            if msg.get("content"):
                last_text = str(msg["content"])
                print(f"\n[{prof_name} turn {turns}]> {last_text}")

            tool_calls = msg.get("tool_calls") or []
            if tool_calls:
                for tc in tool_calls:
                    fn_args = json.loads(tc["function"].get("arguments") or "{}")
                    cmd = str(fn_args.get("command", ""))
                    timeout_s = int(fn_args.get("timeout_s", 120))
                    print(f"\n$ {cmd}")
                    out = _run_bash(work_dir, cmd, timeout_s)
                    preview = out if len(out) < 800 else out[:400] + "\n...\n" + out[-300:]
                    print(preview)
                    messages.append({"role": "tool", "tool_call_id": tc["id"], "content": out})
                if load_state(work_dir).stage == "solved":
                    return {"status": "solved", "turns": turns, "tokens": total_tokens, "summary": last_text}
                continue

            if "[SOLVED]" in last_text or load_state(work_dir).stage == "solved":
                return {"status": "solved", "turns": turns, "tokens": total_tokens, "summary": last_text}
            if "[BLOCKED]" in last_text:
                return {"status": "blocked", "turns": turns, "tokens": total_tokens, "summary": last_text}

            messages.append({
                "role": "user",
                "content": "Continue autonomously without asking for permission. Run the next verification/tool step, or output [SOLVED] / [BLOCKED].",
            })

    return {"status": "max_turns_reached", "turns": turns, "tokens": total_tokens, "summary": last_text}


def main() -> None:
    ap = argparse.ArgumentParser(description="Interactive & Autonomous CTF Orchestrator Chat")
    ap.add_argument("--work", type=Path, default=Path.cwd())
    ap.add_argument("--profile", default="orchestrator")
    ap.add_argument("--models-config", type=Path, default=None)
    ap.add_argument("--auto", action="store_true", help="Run hands-free autonomous solve loop")
    ap.add_argument("--goal", default="Analyze the target, verify prerequisites, and capture the flag / proof.")
    ap.add_argument("--max-turns", type=int, default=25)
    args = ap.parse_args()

    work_dir = args.work.resolve()
    agents_md = Path(__file__).resolve().parent.parent / "freehand" / "AGENTS.md"
    system_prompt = agents_md.read_text(encoding="utf-8") if agents_md.exists() else "You are a CTF Orchestrator."

    prof_name, prof, _ = resolve_profile(args.profile, default_role="orchestrator", registry_path=args.models_config)
    if prof.backend != "openai-compat":
        raise SystemExit(f"Profile '{prof_name}' uses '{prof.backend}'. For Claude Pro chat, run: ./start.sh {work_dir} --claude")

    if args.auto:
        res = run_autonomous(work_dir, prof_name, prof, args.goal, args.max_turns, system_prompt)
        print("\n=== AUTONOMOUS RESULT ===")
        print(json.dumps(res, indent=2))
        return

    transcript_path = work_dir / "artifacts" / "chat_transcript.json"
    transcript_path.parent.mkdir(parents=True, exist_ok=True)
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": f"{system_prompt}\n\nInitial Blackboard:\n{compact_blackboard_summary(work_dir)}"}
    ]
    total_tokens = 0

    print(f"=== CTF Orchestrator Chat | profile={prof_name} | model={prof.resolved_model()} ===")
    print(f"Workspace: {work_dir}")
    print("Commands: /auto [goal]  /state  /profile <name>  /prune  /exit\n")

    with httpx.Client(timeout=240.0) as client:
        while True:
            try:
                user_text = input("\nyou> ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nBye.")
                break
            if not user_text:
                continue
            if user_text in ("/exit", "/quit"):
                break
            if user_text == "/state":
                print(compact_blackboard_summary(work_dir))
                continue
            if user_text.startswith("/auto"):
                g = user_text[5:].strip() or args.goal
                res = run_autonomous(work_dir, prof_name, prof, g, args.max_turns, system_prompt)
                print(json.dumps(res, indent=2))
                continue
            if user_text.startswith("/profile "):
                target = user_text.split(maxsplit=1)[1].strip()
                try:
                    n, p, _ = resolve_profile(target, registry_path=args.models_config)
                    if p.backend != "openai-compat":
                        print(f"[!] '{n}' is claude-cli; call it via: python3 -m tools.worker --profile {n} --goal ...")
                    else:
                        prof_name, prof = n, p
                        print(f"[+] Switched to profile={prof_name} ({prof.resolved_model()} @ {prof.resolved_base_url()})")
                except Exception as exc:
                    print(f"[!] {exc}")
                continue
            if user_text == "/prune":
                transcript_path.write_text(json.dumps(messages, indent=2), encoding="utf-8")
                if len(messages) > 5:
                    messages = safe_prune(transcript_path, 1, len(messages) - 3, note="Pruned prior turns; see state.json")
                    print(f"[+] Pruned cleanly -> {len(messages)} messages")
                else:
                    print("[i] Transcript already compact.")
                continue

            messages.append({"role": "user", "content": user_text})
            while True:
                msg, tok = _call_model(client, prof, messages)
                total_tokens += tok
                messages.append(msg)
                transcript_path.write_text(json.dumps(messages, indent=2), encoding="utf-8")

                if msg.get("content"):
                    print(f"\n[{prof_name}]> {msg['content']}")

                tool_calls = msg.get("tool_calls") or []
                if not tool_calls:
                    print(f"[meter: msgs={len(messages)} total_tokens={total_tokens}]")
                    break

                for tc in tool_calls:
                    fn_args = json.loads(tc["function"].get("arguments") or "{}")
                    cmd = str(fn_args.get("command", ""))
                    timeout_s = int(fn_args.get("timeout_s", 120))
                    print(f"\n$ {cmd}")
                    out = _run_bash(work_dir, cmd, timeout_s)
                    preview = out if len(out) < 800 else out[:400] + "\n...\n" + out[-300:]
                    print(preview)
                    messages.append({"role": "tool", "tool_call_id": tc["id"], "content": out})


if __name__ == "__main__":
    main()

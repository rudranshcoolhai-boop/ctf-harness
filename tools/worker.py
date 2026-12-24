#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import uuid
from pathlib import Path
from typing import Any

import httpx

from tools.blackboard import compact_blackboard_summary, load_state
from tools.models import resolve_profile, run_claude_cli_subtask

MAX_INLINE_BYTES = 8192
MAX_INLINE_LINES = 120
WATCHDOG_REPEAT_LIMIT = 3
WATCHDOG_WINDOW = 5
STALL_STEP_LIMIT = 8

WORKER_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "run_bash",
            "description": "Execute a surgical bash command in the workspace. Outputs over 8 KB are archived automatically.",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "timeout_s": {"type": "integer", "default": 30},
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "restore_artifact",
            "description": "Read a line slice from an archived step output without flooding context.",
            "parameters": {
                "type": "object",
                "properties": {
                    "step_id": {"type": "integer"},
                    "start_line": {"type": "integer", "default": 1},
                    "end_line": {"type": "integer", "default": 120},
                },
                "required": ["step_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "finish",
            "description": "Complete this bounded subtask and return only verified conclusions to the Orchestrator.",
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {"type": "string", "enum": ["success", "blocked", "partial"]},
                    "summary": {"type": "string"},
                    "verified_claims": {"type": "array", "items": {"type": "string"}},
                    "artifact_refs": {"type": "array", "items": {"type": "string"}},
                    "next_recommendation": {"type": "string"},
                },
                "required": ["status", "summary", "verified_claims", "artifact_refs", "next_recommendation"],
            },
        },
    },
]


def _workspace_fingerprint(work_dir: Path) -> str:
    h = hashlib.sha256()
    scripts = work_dir / "scripts"
    if scripts.exists():
        for f in sorted(scripts.rglob("*")):
            if f.is_file():
                st = f.stat()
                h.update(f"{f.relative_to(work_dir)}:{st.st_size}:{int(st.st_mtime_ns)}\n".encode())
    for name in ("state.json", "graph.json"):
        f = work_dir / name
        if f.exists():
            st = f.stat()
            h.update(f"{name}:{st.st_size}:{int(st.st_mtime_ns)}\n".encode())
    return h.hexdigest()


def _failure_signature(command: str, exit_code: int, combined: str) -> str:
    norm_cmd = re.sub(r"\s+", " ", command.strip())
    err_lines = [ln.strip() for ln in combined.splitlines() if ln.strip()]
    tail = err_lines[-1] if err_lines else ""
    rip_match = re.search(r"(SIG[A-Z]+|RIP\s*[:=]\s*0x[0-9a-fA-F]+|Error:.*)", combined)
    err_sig = rip_match.group(0) if rip_match else tail[:160]
    raw = f"{norm_cmd}|{exit_code}|{err_sig}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _resolve_skill_name(work_dir: Path, skill_name: str | None) -> str | None:
    if skill_name and skill_name != "auto":
        return skill_name
    st = load_state(work_dir)
    if st.target.recommended_skills:
        return st.target.recommended_skills[0]
    return None


def _load_skill(skill_name: str | None) -> str:
    if not skill_name:
        return ""
    candidates = [
        Path.home() / ".freehand" / "skills" / skill_name / "SKILL.md",
        Path(__file__).resolve().parent.parent / "freehand" / "skills" / skill_name / "SKILL.md",
    ]
    for p in candidates:
        if p.exists():
            return f"\n--- SKILL ({skill_name}) ---\n{p.read_text(encoding='utf-8')}\n"
    return ""


def _build_system_prompt(skill_text: str) -> str:
    return (
        "You are an isolated CTF execution worker. Complete ONLY the assigned bounded subgoal.\n"
        "Rules:\n"
        "1. State your expected offset/branch/output briefly BEFORE testing, then compare expected vs observed.\n"
        "2. Never perform offset, hex, XOR, or modular math in prose; run Python scripts.\n"
        "3. Use python3 -m tools.tmux_ctl for persistent interactive GDB or pwntools sessions.\n"
        "4. Never dump whole binaries or PCAPs; inspect one function or filtered stream at a time.\n"
        "5. Call finish() as soon as the subgoal is verified or clearly blocked.\n"
        f"{skill_text}"
    )


def run_worker(
    work_dir: Path,
    goal: str,
    stage: str,
    max_steps: int = 12,
    skill: str | None = None,
    resume_id: str | None = None,
    profile: str | None = None,
    registry_path: Path | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    reasoning_effort: str | None = None,
) -> dict[str, Any]:
    work_dir = work_dir.resolve()
    archive_dir = work_dir / "artifacts" / "archive"
    archive_dir.mkdir(parents=True, exist_ok=True)

    active_profile = profile or "direct"
    temperature: float | None = None
    top_p: float | None = None
    fallback_note: str | None = None

    if profile is not None or base_url is None:
        prof_name, prof, reg = resolve_profile(profile, default_role="worker", registry_path=registry_path)
        active_profile = prof_name
        if prof.backend == "claude-cli":
            prompt = (
                f"{_build_system_prompt(_load_skill(_resolve_skill_name(work_dir, skill)))}\n\n"
                f"Stage: {stage}\nAssigned Subgoal: {goal}\n\n"
                f"Current Blackboard:\n{compact_blackboard_summary(work_dir)}\n\n"
                "Return a concise technical summary, verified claims, and artifact paths."
            )
            cc = run_claude_cli_subtask(prof, prompt, work_dir)
            if cc["ok"]:
                return {
                    "worker_id": f"cc_{uuid.uuid4().hex[:8]}",
                    "profile": active_profile,
                    "transcript_path": "",
                    "status": "success",
                    "summary": cc["result"],
                    "verified_claims": [],
                    "failed_attempts": [],
                    "artifact_refs": [],
                    "next_recommendation": "Verify Claude's findings via verify_stage.py.",
                    "steps_used": 1,
                    "tokens_used": 0,
                }
            fb_name = prof.fallback_profile or reg.roles.get("fallback")
            if not fb_name:
                return {
                    "worker_id": f"cc_{uuid.uuid4().hex[:8]}",
                    "profile": active_profile,
                    "transcript_path": "",
                    "status": "blocked",
                    "summary": f"claude-cli failed with no fallback: {cc['error']}",
                    "verified_claims": [],
                    "failed_attempts": [cc["error"]],
                    "artifact_refs": [],
                    "next_recommendation": "Configure a fallback profile in models.json.",
                    "steps_used": 0,
                    "tokens_used": 0,
                }
            fallback_note = f"claude-cli ({prof_name}) fell back to {fb_name}: {cc['error']}"
            active_profile, prof, _ = resolve_profile(fb_name, registry_path=registry_path)

        base_url = base_url or prof.resolved_base_url()
        api_key = api_key or prof.resolved_api_key()
        model = model or prof.resolved_model()
        reasoning_effort = reasoning_effort or prof.reasoning_effort
        temperature = prof.temperature
        top_p = prof.top_p

    base_url = (base_url or os.environ.get("WORKER_BASE_URL", "http://127.0.0.1:8080/v1")).rstrip("/")
    api_key = api_key or os.environ.get("WORKER_API_KEY") or "local"
    model = model or os.environ.get("WORKER_MODEL", "qwen4-35b-a3b")

    worker_id = resume_id or f"w_{uuid.uuid4().hex[:8]}"
    worker_dir = work_dir / "artifacts" / "workers" / worker_id
    worker_dir.mkdir(parents=True, exist_ok=True)
    transcript_path = worker_dir / "transcript.json"

    if resume_id and transcript_path.exists():
        messages: list[dict[str, Any]] = json.loads(transcript_path.read_text(encoding="utf-8"))
    else:
        messages = [
            {"role": "system", "content": _build_system_prompt(_load_skill(_resolve_skill_name(work_dir, skill)))},
            {
                "role": "user",
                "content": (
                    f"Stage: {stage}\n"
                    f"Assigned Subgoal: {goal}\n\n"
                    f"Current Blackboard:\n{compact_blackboard_summary(work_dir)}"
                ),
            },
        ]

    seen_outputs: dict[tuple[str, str], int] = {}
    recent_failures: list[str] = []
    failed_attempts: list[str] = [fallback_note] if fallback_note else []
    artifact_refs: list[str] = []
    step = 0
    stalled_steps = 0
    last_fp = _workspace_fingerprint(work_dir)
    tokens_used = 0
    final_result: dict[str, Any] | None = None

    with httpx.Client(timeout=180.0) as client:
        while step < max_steps:
            payload: dict[str, Any] = {
                "model": model,
                "messages": messages,
                "tools": WORKER_TOOLS,
                "tool_choice": "auto",
            }
            if reasoning_effort:
                payload["reasoning_effort"] = reasoning_effort
            if temperature is not None:
                payload["temperature"] = temperature
            if top_p is not None:
                payload["top_p"] = top_p

            resp = client.post(
                f"{base_url}/chat/completions",
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()
            tokens_used += int((data.get("usage") or {}).get("total_tokens", 0))

            assistant_msg = data["choices"][0]["message"]
            messages.append(assistant_msg)
            transcript_path.write_text(json.dumps(messages, indent=2), encoding="utf-8")

            tool_calls = assistant_msg.get("tool_calls") or []
            if not tool_calls:
                final_result = {
                    "status": "partial",
                    "summary": assistant_msg.get("content") or "Worker stopped without calling finish()",
                    "verified_claims": [],
                    "artifact_refs": artifact_refs,
                    "next_recommendation": "Review worker transcript or refine subgoal.",
                }
                break

            watchdog_tripped = False
            for tc in tool_calls:
                fn_name = tc["function"]["name"]
                raw_args = tc["function"].get("arguments") or "{}"
                fn_args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args

                if fn_name == "finish":
                    final_result = fn_args
                    messages.append({"role": "tool", "tool_call_id": tc["id"], "content": json.dumps({"ok": True})})
                    break

                if fn_name == "restore_artifact":
                    sid = int(fn_args["step_id"])
                    start_l = max(1, int(fn_args.get("start_line", 1)))
                    end_l = max(start_l, int(fn_args.get("end_line", start_l + 119)))
                    log_file = archive_dir / f"{worker_id}_step_{sid}.log"
                    if not log_file.exists():
                        out_str = f"error: archive step {sid} not found"
                    else:
                        lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
                        out_str = (
                            f"[restored step {sid} lines {start_l}-{min(end_l, len(lines))} of {len(lines)}]\n"
                            + "\n".join(lines[start_l - 1 : end_l])
                        )
                    messages.append({"role": "tool", "tool_call_id": tc["id"], "content": out_str})
                    continue

                if fn_name == "run_bash":
                    step += 1
                    cmd = str(fn_args["command"])
                    timeout_s = int(fn_args.get("timeout_s", 30))
                    try:
                        proc = subprocess.run(
                            ["bash", "-lc", cmd],
                            cwd=work_dir,
                            capture_output=True,
                            text=True,
                            timeout=timeout_s,
                        )
                        exit_code = proc.returncode
                        combined = proc.stdout + ("\n[stderr]\n" + proc.stderr if proc.stderr else "")
                    except subprocess.TimeoutExpired as exc:
                        exit_code = 124
                        combined = f"Command timed out after {timeout_s}s\n{exc.stdout or ''}\n{exc.stderr or ''}"

                    log_path = archive_dir / f"{worker_id}_step_{step}.log"
                    log_path.write_text(combined, encoding="utf-8")
                    rel_log = str(log_path.relative_to(work_dir))

                    out_hash = hashlib.sha256(combined.encode("utf-8", errors="replace")).hexdigest()
                    dedup_key = (cmd.strip(), out_hash)
                    lines = combined.splitlines()
                    byte_len = len(combined.encode("utf-8", errors="replace"))

                    if dedup_key in seen_outputs:
                        prev_step = seen_outputs[dedup_key]
                        tool_reply = (
                            f"exit_code={exit_code} | DUPLICATE output identical to step {prev_step}. "
                            f"Call restore_artifact(step_id={prev_step}) to inspect."
                        )
                    elif byte_len > MAX_INLINE_BYTES or len(lines) > MAX_INLINE_LINES:
                        seen_outputs[dedup_key] = step
                        artifact_refs.append(rel_log)
                        tool_reply = (
                            f"exit_code={exit_code} | OFFLOADED ({byte_len} bytes, {len(lines)} lines) -> {rel_log}\n"
                            f"Use restore_artifact(step_id={step}, start_line=..., end_line=...) to read slices.\n"
                            f"--- HEAD (20 lines) ---\n" + "\n".join(lines[:20]) + "\n"
                            f"--- TAIL (20 lines) ---\n" + "\n".join(lines[-20:])
                        )
                    else:
                        seen_outputs[dedup_key] = step
                        tool_reply = f"exit_code={exit_code}\n{combined}"

                    messages.append({"role": "tool", "tool_call_id": tc["id"], "content": tool_reply})

                    if exit_code != 0:
                        sig = _failure_signature(cmd, exit_code, combined)
                        recent_failures.append(sig)
                        failed_attempts.append(f"step {step} (exit {exit_code}): {cmd[:100]}")
                        if recent_failures[-WATCHDOG_WINDOW:].count(sig) >= WATCHDOG_REPEAT_LIMIT:
                            watchdog_tripped = True
                            final_result = {
                                "status": "watchdog_abort",
                                "summary": f"Aborted after {WATCHDOG_REPEAT_LIMIT} identical failing signatures ({sig}) on command: {cmd[:120]}",
                                "verified_claims": [],
                                "artifact_refs": sorted(set(artifact_refs + [rel_log])),
                                "next_recommendation": "Inspect last archived log, diagnose root cause, or rewind workspace.",
                            }
                            break

                    cur_fp = _workspace_fingerprint(work_dir)
                    if cur_fp != last_fp:
                        last_fp = cur_fp
                        stalled_steps = 0
                    else:
                        stalled_steps += 1
                        if stalled_steps >= STALL_STEP_LIMIT:
                            watchdog_tripped = True
                            final_result = {
                                "status": "watchdog_abort",
                                "summary": f"Aborted after {STALL_STEP_LIMIT} steps with no workspace/script progress.",
                                "verified_claims": [],
                                "artifact_refs": sorted(set(artifact_refs + [rel_log])),
                                "next_recommendation": "Narrow the subgoal or switch strategy.",
                            }
                            break

            transcript_path.write_text(json.dumps(messages, indent=2), encoding="utf-8")
            if final_result is not None or watchdog_tripped:
                break

    if final_result is None:
        final_result = {
            "status": "max_steps_reached",
            "summary": f"Reached step cap ({max_steps}) without calling finish().",
            "verified_claims": [],
            "artifact_refs": sorted(set(artifact_refs)),
            "next_recommendation": "Inspect transcript or resume with a narrower subgoal.",
        }

    return {
        "worker_id": worker_id,
        "profile": active_profile,
        "transcript_path": str(transcript_path.relative_to(work_dir)),
        "status": final_result.get("status", "partial"),
        "summary": final_result.get("summary", ""),
        "verified_claims": final_result.get("verified_claims", []),
        "failed_attempts": failed_attempts[-6:],
        "artifact_refs": sorted(set(artifact_refs + final_result.get("artifact_refs", []))),
        "next_recommendation": final_result.get("next_recommendation", ""),
        "steps_used": step,
        "tokens_used": tokens_used,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Isolated CTF worker with multi-model profiles, ReFold offloading, and 3-strike watchdog")
    ap.add_argument("--work", type=Path, default=Path.cwd())
    ap.add_argument("--goal", required=True)
    ap.add_argument("--stage", default="recon")
    ap.add_argument("--max-steps", type=int, default=12)
    ap.add_argument("--skill", default=None)
    ap.add_argument("--resume", default=None)
    ap.add_argument("--profile", default=None, help="Role or profile from models.json (worker, consultant, claude_pro, qwen_fast, etc.)")
    ap.add_argument("--models-config", type=Path, default=None)
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--api-key", default=None)
    ap.add_argument("--model", default=None)
    ap.add_argument("--reasoning-effort", default=None)
    args = ap.parse_args()
    result = run_worker(
        work_dir=args.work,
        goal=args.goal,
        stage=args.stage,
        max_steps=args.max_steps,
        skill=args.skill,
        resume_id=args.resume,
        profile=args.profile,
        registry_path=args.models_config,
        base_url=args.base_url,
        api_key=args.api_key,
        model=args.model,
        reasoning_effort=args.reasoning_effort,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

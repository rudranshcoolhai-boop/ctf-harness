#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field


class ModelProfile(BaseModel):
    backend: Literal["openai-compat", "claude-cli"] = "openai-compat"
    base_url: str | None = None
    base_url_env: str | None = None
    api_key_env: str | None = None
    model: str = "qwen4-35b-a3b"
    model_env: str | None = None
    reasoning_effort: str | None = None
    temperature: float | None = None
    top_p: float | None = None
    claude_bin: str = "claude"
    max_turns: int = 6
    fallback_profile: str | None = None

    def resolved_base_url(self) -> str:
        if self.base_url_env and os.environ.get(self.base_url_env):
            return os.environ[self.base_url_env].rstrip("/")
        return (self.base_url or "http://127.0.0.1:8080/v1").rstrip("/")

    def resolved_api_key(self) -> str:
        if self.api_key_env and os.environ.get(self.api_key_env):
            return os.environ[self.api_key_env]
        return "local"

    def resolved_model(self) -> str:
        if self.model_env and os.environ.get(self.model_env):
            return os.environ[self.model_env]
        if self.model_env == "QWEN_WORKER_MODEL" and os.environ.get("QWEN_MODEL"):
            return os.environ["QWEN_MODEL"]
        return self.model


class ModelRegistry(BaseModel):
    roles: dict[str, str] = Field(default_factory=dict)
    profiles: dict[str, ModelProfile] = Field(default_factory=dict)


REFUSAL_OR_LIMIT_MARKERS = (
    "hit your limit",
    "rate limit",
    "usage limit",
    "extra usage",
    "i cannot assist",
    "i can't help with",
    "cannot help with offensive",
    "usage policy",
)


def load_registry(explicit_path: Path | None = None) -> ModelRegistry:
    candidates = [
        explicit_path,
        Path(os.environ["CTF_MODELS_CONFIG"]) if os.environ.get("CTF_MODELS_CONFIG") else None,
        Path.cwd() / "models.json",
        Path.home() / ".freehand" / "models.json",
        Path(__file__).resolve().parent.parent / "models.json",
        Path(__file__).resolve().parent.parent / "models.example.json",
    ]
    for p in candidates:
        if p and p.exists():
            return ModelRegistry.model_validate_json(p.read_text(encoding="utf-8"))
    raise FileNotFoundError("No models.json or models.example.json found")


def resolve_profile(
    profile_or_role: str | None = None,
    default_role: str = "worker",
    registry_path: Path | None = None,
) -> tuple[str, ModelProfile, ModelRegistry]:
    reg = load_registry(registry_path)
    key = profile_or_role or default_role
    if key in reg.roles:
        key = reg.roles[key]
    if key not in reg.profiles:
        raise KeyError(f"Unknown profile/role '{profile_or_role}'. Available: {list(reg.profiles)}")
    return key, reg.profiles[key], reg


def run_claude_cli_subtask(
    profile: ModelProfile,
    prompt: str,
    work_dir: Path,
    allowed_tools: str = "Read,Grep,Glob,Bash",
    timeout_s: int = 240,
) -> dict[str, Any]:
    """Run official Claude Code CLI headlessly using a Pro/Max subscription."""
    if not shutil.which(profile.claude_bin):
        return {"ok": False, "fallback_needed": True, "error": f"'{profile.claude_bin}' CLI not found in PATH"}

    cmd = [
        profile.claude_bin,
        "-p",
        prompt,
        "--output-format",
        "json",
        "--max-turns",
        str(profile.max_turns),
        "--allowedTools",
        allowed_tools,
    ]
    if profile.model:
        cmd.extend(["--model", profile.model])

    # Strip ANTHROPIC_API_KEY so the CLI uses the authenticated Pro subscription instead of API billing
    env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
    try:
        proc = subprocess.run(
            cmd,
            cwd=work_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "fallback_needed": True, "error": f"claude CLI timed out after {timeout_s}s"}

    raw = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    lower_all = (raw + "\n" + err).lower()

    if proc.returncode != 0 or any(m in lower_all for m in REFUSAL_OR_LIMIT_MARKERS):
        return {
            "ok": False,
            "fallback_needed": True,
            "error": (err or raw)[:400] or f"claude exited with code {proc.returncode}",
        }

    try:
        parsed = json.loads(raw)
        result_text = parsed.get("result") or raw
        session_id = parsed.get("session_id")
    except json.JSONDecodeError:
        result_text = raw
        session_id = None

    return {"ok": True, "fallback_needed": False, "session_id": session_id, "result": result_text}


def main() -> None:
    ap = argparse.ArgumentParser(description="Inspect or resolve multi-model profiles")
    ap.add_argument("--config", type=Path, default=None)
    ap.add_argument("--show", default=None, help="Resolve a role or profile name")
    ap.add_argument("--env-exports", default=None, help="Print shell export lines for a role/profile")
    args = ap.parse_args()
    if args.env_exports:
        name, prof, _ = resolve_profile(args.env_exports, registry_path=args.config)
        print(f"export CTF_ACTIVE_PROFILE={json.dumps(name)}")
        print(f"export CTF_ACTIVE_BACKEND={json.dumps(prof.backend)}")
        print(f"export CTF_ACTIVE_BASE_URL={json.dumps(prof.resolved_base_url())}")
        print(f"export CTF_ACTIVE_MODEL={json.dumps(prof.resolved_model())}")
        print(f"export CTF_ACTIVE_KEY_ENV={json.dumps(prof.api_key_env or 'QWEN_API_KEY')}")
        print(f"export CTF_ACTIVE_EFFORT={json.dumps(prof.reasoning_effort or '')}")
    elif args.show:
        name, prof, _ = resolve_profile(args.show, registry_path=args.config)
        out = {
            "resolved_profile": name,
            "backend": prof.backend,
            "base_url": prof.resolved_base_url(),
            "model": prof.resolved_model(),
            "api_key_env": prof.api_key_env,
            "reasoning_effort": prof.reasoning_effort,
            "fallback_profile": prof.fallback_profile,
        }
        print(json.dumps(out, indent=2))
    else:
        print(load_registry(args.config).model_dump_json(indent=2))


if __name__ == "__main__":
    main()

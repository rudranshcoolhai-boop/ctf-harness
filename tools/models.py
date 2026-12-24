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

TIER_ALIASES: dict[str, str] = {
    "1": "orchestrator",
    "t1": "orchestrator",
    "tier1": "orchestrator",
    "orchestrator": "orchestrator",
    "2": "worker",
    "t2": "worker",
    "tier2": "worker",
    "worker": "worker",
    "3": "consultant",
    "t3": "consultant",
    "tier3": "consultant",
    "consultant": "consultant",
    "fallback": "fallback",
}


def _load_dotenv_if_present() -> None:
    """Load key=value pairs from repo or cwd .env without overriding already-set env vars."""
    candidates = [Path.cwd() / ".env", Path(__file__).resolve().parent.parent / ".env"]
    for env_path in candidates:
        if not env_path.exists():
            continue
        for raw in env_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip().removeprefix("export ").strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v


def _mask_key(key: str) -> str:
    if not key or key == "local":
        return key or "(none)"
    if len(key) <= 8:
        return "***"
    return f"{key[:4]}...{key[-4:]}"


class ModelProfile(BaseModel):
    backend: Literal["openai-compat", "claude-cli"] = "openai-compat"
    base_url: str | None = None
    base_url_env: str | None = None
    api_key: str | None = None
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
        _load_dotenv_if_present()
        if self.base_url_env and os.environ.get(self.base_url_env):
            return os.environ[self.base_url_env].rstrip("/")
        return (self.base_url or "http://127.0.0.1:8080/v1").rstrip("/")

    def resolved_api_key(self) -> str:
        _load_dotenv_if_present()
        if self.api_key:
            return self.api_key
        if self.api_key_env and os.environ.get(self.api_key_env):
            return os.environ[self.api_key_env]
        return "local"

    def resolved_model(self) -> str:
        _load_dotenv_if_present()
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


def default_user_config_path() -> Path:
    return Path(__file__).resolve().parent.parent / "models.json"


def load_registry(explicit_path: Path | None = None) -> ModelRegistry:
    _load_dotenv_if_present()
    candidates = [
        explicit_path,
        Path(os.environ["CTF_MODELS_CONFIG"]) if os.environ.get("CTF_MODELS_CONFIG") else None,
        Path.cwd() / "models.json",
        Path.home() / ".freehand" / "models.json",
        default_user_config_path(),
        Path(__file__).resolve().parent.parent / "models.example.json",
    ]
    for p in candidates:
        if p and p.exists():
            return ModelRegistry.model_validate_json(p.read_text(encoding="utf-8"))
    raise FileNotFoundError("No models.json or models.example.json found")


def save_registry(reg: ModelRegistry, target_path: Path | None = None) -> Path:
    dest = target_path or default_user_config_path()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(reg.model_dump_json(indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    return dest


def resolve_profile(
    profile_or_role: str | None = None,
    default_role: str = "worker",
    registry_path: Path | None = None,
) -> tuple[str, ModelProfile, ModelRegistry]:
    reg = load_registry(registry_path)
    key = TIER_ALIASES.get((profile_or_role or default_role).lower(), profile_or_role or default_role)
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

    env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
    try:
        proc = subprocess.run(cmd, cwd=work_dir, env=env, capture_output=True, text=True, timeout=timeout_s)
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


def add_or_update_profile(
    name: str,
    base_url: str,
    model: str,
    api_key: str | None = None,
    api_key_env: str | None = None,
    tier: str | None = None,
    effort: str | None = None,
    config_path: Path | None = None,
) -> Path:
    reg = load_registry(config_path)
    reg.profiles[name] = ModelProfile(
        backend="openai-compat",
        base_url=base_url.rstrip("/"),
        api_key=api_key,
        api_key_env=api_key_env,
        model=model,
        reasoning_effort=effort,
    )
    if tier:
        canonical = TIER_ALIASES.get(tier.lower())
        if not canonical:
            raise ValueError(f"Unknown tier '{tier}'. Use: orchestrator (t1), worker (t2), consultant (t3), fallback")
        reg.roles[canonical] = name
    return save_registry(reg, config_path)


def set_tier(tier: str, profile_name: str, config_path: Path | None = None) -> Path:
    canonical = TIER_ALIASES.get(tier.lower())
    if not canonical:
        raise ValueError(f"Unknown tier '{tier}'. Use: orchestrator (t1), worker (t2), consultant (t3), fallback")
    reg = load_registry(config_path)
    if profile_name not in reg.profiles:
        raise KeyError(f"Profile '{profile_name}' not found. Available: {list(reg.profiles)}")
    reg.roles[canonical] = profile_name
    return save_registry(reg, config_path)


def main() -> None:
    ap = argparse.ArgumentParser(description="Manage multi-model API profiles and tiers (stored in gitignored models.json)")
    ap.add_argument("--config", type=Path, default=None)
    ap.add_argument("--show", default=None, help="Resolve a role/tier or profile name")
    ap.add_argument("--env-exports", default=None, help="Print shell export lines for start.sh")

    sub = ap.add_subparsers(dest="cmd")

    p_add = sub.add_parser("add", help="Add or update an API profile in gitignored models.json")
    p_add.add_argument("name", help="Profile name (e.g. my_qwen, deepseek_fast, gemini_neon)")
    p_add.add_argument("--url", required=True, help="OpenAI-compatible base URL (ending in /v1)")
    p_add.add_argument("--model", required=True, help="Model ID expected by the API")
    p_add.add_argument("--key", default=None, help="API key (saved directly in chmod 600 gitignored models.json)")
    p_add.add_argument("--key-env", default=None, help="Alternative: env var name holding the key")
    p_add.add_argument("--tier", default=None, help="Assign to tier: orchestrator|t1, worker|t2, consultant|t3, fallback")
    p_add.add_argument("--effort", default=None, help="Optional reasoning_effort (low|high|xhigh)")

    p_tier = sub.add_parser("set-tier", help="Assign an existing profile to a tier")
    p_tier.add_argument("tier", help="orchestrator|t1, worker|t2, consultant|t3, fallback")
    p_tier.add_argument("profile", help="Existing profile name")

    sub.add_parser("list", help="List tiers and profiles (API keys masked)")

    args = ap.parse_args()

    if args.cmd == "add":
        dest = add_or_update_profile(
            name=args.name,
            base_url=args.url,
            model=args.model,
            api_key=args.key,
            api_key_env=args.key_env,
            tier=args.tier,
            effort=args.effort,
            config_path=args.config,
        )
        print(f"[+] Saved profile '{args.name}' -> {dest} (chmod 600, gitignored)")
        if args.tier:
            print(f"[+] Assigned tier '{TIER_ALIASES[args.tier.lower()]}' -> '{args.name}'")
        return

    if args.cmd == "set-tier":
        dest = set_tier(args.tier, args.profile, config_path=args.config)
        print(f"[+] Updated tier '{TIER_ALIASES[args.tier.lower()]}' -> '{args.profile}' in {dest}")
        return

    if args.cmd == "list":
        reg = load_registry(args.config)
        summary = {
            "tiers": reg.roles,
            "profiles": {
                k: {
                    "backend": p.backend,
                    "base_url": p.resolved_base_url() if p.backend == "openai-compat" else None,
                    "model": p.resolved_model(),
                    "api_key": _mask_key(p.resolved_api_key()) if p.backend == "openai-compat" else "(claude-cli)",
                    "effort": p.reasoning_effort,
                }
                for k, p in reg.profiles.items()
            },
        }
        print(json.dumps(summary, indent=2))
        return

    if args.env_exports:
        name, prof, _ = resolve_profile(args.env_exports, registry_path=args.config)
        resolved_key = prof.resolved_api_key()
        key_env = prof.api_key_env or "CTF_ACTIVE_API_KEY"
        print(f"export CTF_ACTIVE_PROFILE={json.dumps(name)}")
        print(f"export CTF_ACTIVE_BACKEND={json.dumps(prof.backend)}")
        print(f"export CTF_ACTIVE_BASE_URL={json.dumps(prof.resolved_base_url())}")
        print(f"export CTF_ACTIVE_MODEL={json.dumps(prof.resolved_model())}")
        if prof.api_key:
            print(f"export CTF_ACTIVE_API_KEY={json.dumps(resolved_key)}")
            print('export CTF_ACTIVE_KEY_ENV="CTF_ACTIVE_API_KEY"')
        else:
            print(f"export CTF_ACTIVE_KEY_ENV={json.dumps(key_env)}")
        print(f"export CTF_ACTIVE_EFFORT={json.dumps(prof.reasoning_effort or '')}")
    elif args.show:
        name, prof, _ = resolve_profile(args.show, registry_path=args.config)
        print(json.dumps({
            "resolved_profile": name,
            "backend": prof.backend,
            "base_url": prof.resolved_base_url(),
            "model": prof.resolved_model(),
            "api_key_masked": _mask_key(prof.resolved_api_key()),
            "reasoning_effort": prof.reasoning_effort,
            "fallback_profile": prof.fallback_profile,
        }, indent=2))
    else:
        print(load_registry(args.config).model_dump_json(indent=2))


if __name__ == "__main__":
    main()

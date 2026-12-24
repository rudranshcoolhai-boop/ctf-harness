#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
MAX_BYTES = 8192


def _ensure_tmux() -> None:
    if not shutil.which("tmux"):
        sys.exit("error: tmux is not installed")


def _cap_output(text: str, name: str, raw: bool, work_dir: Path) -> str:
    cleaned = text if raw else ANSI_RE.sub("", text)
    if len(cleaned.encode("utf-8")) <= MAX_BYTES:
        return cleaned
    out_dir = work_dir / "artifacts"
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / f"tmux_{name}_{int(time.time())}.log"
    log_path.write_text(cleaned, encoding="utf-8")
    lines = cleaned.splitlines()
    return "\n".join(
        [
            f"[tmux output capped: {len(cleaned)} bytes, {len(lines)} lines -> {log_path}]",
            *lines[-60:],
        ]
    )


def _capture(name: str, lines: int) -> str:
    res = subprocess.run(
        ["tmux", "capture-pane", "-p", "-t", name, "-S", f"-{lines}"],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        sys.exit(f"error capturing session '{name}': {res.stderr.strip()}")
    return res.stdout


def main() -> None:
    _ensure_tmux()
    ap = argparse.ArgumentParser(description="Persistent interactive PTY sessions over tmux (GDB/pwntools)")
    ap.add_argument("--work", type=Path, default=Path.cwd())
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_start = sub.add_parser("start")
    p_start.add_argument("name")
    p_start.add_argument("command", nargs=argparse.REMAINDER)

    p_send = sub.add_parser("send")
    p_send.add_argument("name")
    p_send.add_argument("text")
    p_send.add_argument("--wait", type=float, default=0.4)
    p_send.add_argument("--no-enter", action="store_true")
    p_send.add_argument("--lines", type=int, default=120)
    p_send.add_argument("--raw", action="store_true")

    p_read = sub.add_parser("read")
    p_read.add_argument("name")
    p_read.add_argument("--lines", type=int, default=120)
    p_read.add_argument("--raw", action="store_true")

    sub.add_parser("list")

    p_kill = sub.add_parser("kill")
    p_kill.add_argument("name")

    args = ap.parse_args()

    if args.cmd == "start":
        cmd_str = " ".join(args.command) if args.command else "bash"
        subprocess.run(["tmux", "new-session", "-d", "-s", args.name, cmd_str], check=True)
        subprocess.run(["tmux", "set-option", "-t", args.name, "history-limit", "20000"], check=True)
        print(f"started tmux session: {args.name}")
    elif args.cmd == "send":
        send_cmd = ["tmux", "send-keys", "-t", args.name, "-l", args.text]
        subprocess.run(send_cmd, check=True)
        if not args.no_enter:
            subprocess.run(["tmux", "send-keys", "-t", args.name, "C-m"], check=True)
        time.sleep(args.wait)
        print(_cap_output(_capture(args.name, args.lines), args.name, args.raw, args.work))
    elif args.cmd == "read":
        print(_cap_output(_capture(args.name, args.lines), args.name, args.raw, args.work))
    elif args.cmd == "list":
        res = subprocess.run(["tmux", "list-sessions"], capture_output=True, text=True)
        print(res.stdout.strip() if res.returncode == 0 else "no active sessions")
    elif args.cmd == "kill":
        subprocess.run(["tmux", "kill-session", "-t", args.name], check=True)
        print(f"killed tmux session: {args.name}")


if __name__ == "__main__":
    main()

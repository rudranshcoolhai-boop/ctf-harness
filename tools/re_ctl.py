#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import time
from pathlib import Path

MAX_INLINE_BYTES = 8192


def _cap(work_dir: Path, label: str, text: str) -> str:
    if len(text.encode("utf-8", errors="replace")) <= MAX_INLINE_BYTES:
        return text
    out_dir = work_dir / "artifacts"
    out_dir.mkdir(parents=True, exist_ok=True)
    p = out_dir / f"re_{label}_{int(time.time())}.log"
    p.write_text(text, encoding="utf-8")
    lines = text.splitlines()
    return (
        f"[RE output capped: {len(text)} bytes, {len(lines)} lines -> {p}]\n"
        + "\n".join(lines[:40])
        + "\n...\n"
        + "\n".join(lines[-20:])
    )


def _run(cmd: list[str], cwd: Path, timeout_s: int = 30) -> str:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout_s)
    return (proc.stdout + ("\n[stderr]\n" + proc.stderr if proc.stderr else "")).strip()


def list_functions(work_dir: Path, binary: Path, flt: str | None = None) -> str:
    if shutil.which("idb"):
        out = _run(["idb", "triage", str(binary)], work_dir)
    elif shutil.which("r2"):
        out = _run(["r2", "-q", "-c", "aa; afl", str(binary)], work_dir)
    elif shutil.which("nm"):
        out = _run(["nm", "-C", "--defined-only", str(binary)], work_dir)
    else:
        return "error: no RE backend found (install idb, radare2, or binutils)"
    if flt:
        rx = re.compile(flt, re.I)
        out = "\n".join(ln for ln in out.splitlines() if rx.search(ln))
    return _cap(work_dir, "functions", out)


def show_function(work_dir: Path, binary: Path, func: str) -> str:
    if shutil.which("idb"):
        out = _run(["idb", "decompile", str(binary), func], work_dir)
    elif shutil.which("r2"):
        out = _run(["r2", "-q", "-c", f"aa; s {func}; pdf", str(binary)], work_dir)
    elif shutil.which("objdump"):
        out = _run(["objdump", "-d", "-M", "intel", f"--disassemble={func}", str(binary)], work_dir)
    else:
        return "error: no RE backend found"
    return _cap(work_dir, f"func_{re.sub(r'[^A-Za-z0-9_]', '_', func)}", out)


def grep_strings(work_dir: Path, binary: Path, pattern: str | None = None) -> str:
    if not shutil.which("strings"):
        raw = binary.read_bytes()
        found = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{4,}", raw)]
        out = "\n".join(found)
    else:
        out = _run(["strings", "-n", "4", "-t", "x", str(binary)], work_dir)
    if pattern:
        rx = re.compile(pattern, re.I)
        out = "\n".join(ln for ln in out.splitlines() if rx.search(ln))
    return _cap(work_dir, "strings", out)


def main() -> None:
    ap = argparse.ArgumentParser(description="Function-at-a-time RE helper (auto-picks idb -> r2 -> objdump/nm)")
    ap.add_argument("--work", type=Path, default=Path.cwd())
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_fn = sub.add_parser("functions")
    p_fn.add_argument("binary", type=Path)
    p_fn.add_argument("--filter", default=None)

    p_show = sub.add_parser("show")
    p_show.add_argument("binary", type=Path)
    p_show.add_argument("func")

    p_str = sub.add_parser("strings")
    p_str.add_argument("binary", type=Path)
    p_str.add_argument("--grep", default=None)

    args = ap.parse_args()
    bpath = args.binary if args.binary.is_absolute() else (args.work / args.binary)
    if args.cmd == "functions":
        print(list_functions(args.work, bpath, args.filter))
    elif args.cmd == "show":
        print(show_function(args.work, bpath, args.func))
    elif args.cmd == "strings":
        print(grep_strings(args.work, bpath, args.grep))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
from pathlib import Path

from tools.blackboard import (
    Category,
    ChallengeState,
    ExplorationGraph,
    GraphNode,
    TargetInfo,
    save_graph,
    save_state,
)


def _run(cmd: list[str], cwd: Path) -> str:
    if not shutil.which(cmd[0]):
        return f"[tool missing: {cmd[0]}]"
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    return (res.stdout + "\n" + res.stderr).strip()


def _detect_protections(binary: Path, cwd: Path) -> tuple[str | None, list[str], str]:
    logs: list[str] = []
    file_out = _run(["file", str(binary)], cwd)
    readelf_h = _run(["readelf", "-h", str(binary)], cwd)
    readelf_l = _run(["readelf", "-lW", str(binary)], cwd)
    readelf_d = _run(["readelf", "-d", str(binary)], cwd)
    readelf_s = _run(["readelf", "-sW", str(binary)], cwd)
    ldd_out = _run(["ldd", str(binary)], cwd)

    for label, text in [
        ("file", file_out),
        ("readelf -h", readelf_h),
        ("readelf -lW", readelf_l),
        ("readelf -d", readelf_d),
        ("ldd", ldd_out),
    ]:
        logs.append(f"=== {label} ===\n{text}\n")

    arch = None
    m_arch = re.search(r"Machine:\s+(.+)", readelf_h)
    if m_arch:
        arch = m_arch.group(1).strip()

    protections: list[str] = []
    if "DYN (" in readelf_h or "pie executable" in file_out.lower():
        protections.append("PIE")
    if "GNU_STACK" in readelf_l and not re.search(r"GNU_STACK.*RWE", readelf_l):
        protections.append("NX")
    if "GNU_RELRO" in readelf_l:
        protections.append("Full RELRO" if "BIND_NOW" in readelf_d else "Partial RELRO")
    if "__stack_chk_fail" in readelf_s:
        protections.append("Canary")

    return arch, protections, "\n".join(logs)


def _find_bundled_libs(work_dir: Path) -> tuple[str | None, str | None]:
    libc = next((str(p.relative_to(work_dir)) for p in work_dir.rglob("*libc*.so*") if p.is_file()), None)
    ld = next((str(p.relative_to(work_dir)) for p in work_dir.rglob("*ld-*.so*") if p.is_file()), None)
    return libc, ld


def _init_git(work_dir: Path) -> str:
    if not (work_dir / ".git").exists():
        subprocess.run(["git", "init", "-q"], cwd=work_dir, check=True)
        subprocess.run(["git", "config", "user.email", "ctf-harness@local"], cwd=work_dir, check=True)
        subprocess.run(["git", "config", "user.name", "CTF Harness"], cwd=work_dir, check=True)
    subprocess.run(["git", "add", "-A"], cwd=work_dir, check=True)
    subprocess.run(
        ["git", "commit", "-q", "--allow-empty", "-m", "chore: initial deterministic recon"],
        cwd=work_dir,
        check=True,
    )
    sha = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=work_dir, text=True).strip()
    return sha


def init_challenge(
    work_dir: Path,
    target_path: str | None = None,
    category: Category = "pwn",
    remote: str | None = None,
) -> ChallengeState:
    work_dir = work_dir.resolve()
    (work_dir / "artifacts" / "archive").mkdir(parents=True, exist_ok=True)
    (work_dir / "scripts").mkdir(parents=True, exist_ok=True)

    resolved_target: Path | None = None
    if target_path:
        p = Path(target_path)
        resolved_target = p if p.is_absolute() else (work_dir / p)
    else:
        for cand in sorted(work_dir.rglob("*")):
            if cand.is_file() and ".git" not in cand.parts and "artifacts" not in cand.parts:
                if cand.suffix in (".pcap", ".pcapng"):
                    resolved_target = cand
                    category = "pcap"
                    break
                head = cand.read_bytes()[:4]
                if head == b"\x7fELF":
                    resolved_target = cand
                    break

    info = TargetInfo(remote=remote)
    if resolved_target and resolved_target.exists():
        rel = str(resolved_target.relative_to(work_dir))
        info.binary_path = rel
        if resolved_target.suffix in (".pcap", ".pcapng"):
            phs = _run(["tshark", "-r", str(resolved_target), "-q", "-z", "io,phs"], work_dir)
            conv = _run(["tshark", "-r", str(resolved_target), "-q", "-z", "conv,tcp"], work_dir)
            (work_dir / "artifacts" / "recon_pcap.log").write_text(
                f"=== protocol hierarchy ===\n{phs}\n\n=== tcp conversations ===\n{conv}\n",
                encoding="utf-8",
            )
        elif resolved_target.read_bytes()[:4] == b"\x7fELF":
            arch, prots, log_text = _detect_protections(resolved_target, work_dir)
            info.arch = arch
            info.protections = prots
            info.libc_path, info.ld_path = _find_bundled_libs(work_dir)
            (work_dir / "artifacts" / "recon_elf.log").write_text(log_text, encoding="utf-8")

    state = ChallengeState(
        challenge_name=work_dir.name,
        category=category,
        target=info,
        stage="recon",
    )
    save_state(work_dir, state)
    save_graph(
        work_dir,
        ExplorationGraph(
            nodes=[
                GraphNode(
                    id="N0",
                    hypothesis="Initial recon completed; identify primary bug class and required prerequisites",
                    status="open",
                    artifact_refs=["artifacts/recon_elf.log"]
                    if (work_dir / "artifacts" / "recon_elf.log").exists()
                    else [],
                )
            ]
        ),
    )
    sha = _init_git(work_dir)
    state.last_good_commit = sha
    save_state(work_dir, state)
    subprocess.run(["git", "add", "state.json"], cwd=work_dir, check=True)
    subprocess.run(["git", "commit", "-q", "--amend", "--no-edit"], cwd=work_dir, check=True)
    return state


def main() -> None:
    ap = argparse.ArgumentParser(description="Initialize CTF workspace blackboard, recon, and git repo")
    ap.add_argument("--work", type=Path, default=Path.cwd())
    ap.add_argument("--target", type=str, default=None)
    ap.add_argument("--category", choices=["pwn", "rev", "pcap", "crypto", "web", "misc"], default="pwn")
    ap.add_argument("--remote", type=str, default=None)
    args = ap.parse_args()
    state = init_challenge(args.work, args.target, args.category, args.remote)
    print(state.model_dump_json(indent=2))


if __name__ == "__main__":
    main()

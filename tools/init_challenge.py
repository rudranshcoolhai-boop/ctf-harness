#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
from pathlib import Path

from tools.auto_route import inspect_workspace
from tools.blackboard import (
    Category,
    ChallengeState,
    ExplorationGraph,
    GraphNode,
    TargetInfo,
    save_graph,
    save_state,
)
from tools.web_ctl import record_soft404_baseline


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
    return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=work_dir, text=True).strip()


def init_challenge(
    work_dir: Path,
    target_path: str | None = None,
    category: Category | None = None,
    remote: str | None = None,
    web_url: str | None = None,
) -> ChallengeState:
    work_dir = work_dir.resolve()
    (work_dir / "artifacts" / "archive").mkdir(parents=True, exist_ok=True)
    (work_dir / "scripts").mkdir(parents=True, exist_ok=True)

    route = inspect_workspace(work_dir, web_url=web_url)
    final_category: Category = category or route["category"]  # type: ignore[assignment]

    resolved_target: Path | None = None
    if target_path:
        p = Path(target_path)
        resolved_target = p if p.is_absolute() else (work_dir / p)
    elif route["primary_target"] and not str(route["primary_target"]).startswith(("http://", "https://")):
        resolved_target = work_dir / route["primary_target"]

    info = TargetInfo(
        remote=remote,
        web_url=web_url,
        recommended_skills=route["recommended_skills"],
        available_tools=route["available_tools"],
    )

    artifact_refs: list[str] = []
    if resolved_target and resolved_target.exists():
        rel = str(resolved_target.relative_to(work_dir))
        info.binary_path = rel
        if resolved_target.suffix.lower() in (".pcap", ".pcapng"):
            phs = _run(["tshark", "-r", str(resolved_target), "-q", "-z", "io,phs"], work_dir)
            conv = _run(["tshark", "-r", str(resolved_target), "-q", "-z", "conv,tcp"], work_dir)
            (work_dir / "artifacts" / "recon_pcap.log").write_text(
                f"=== protocol hierarchy ===\n{phs}\n\n=== tcp conversations ===\n{conv}\n",
                encoding="utf-8",
            )
            artifact_refs.append("artifacts/recon_pcap.log")
        elif resolved_target.read_bytes()[:4] == b"\x7fELF":
            arch, prots, log_text = _detect_protections(resolved_target, work_dir)
            info.arch = arch
            info.protections = prots
            info.libc_path, info.ld_path = _find_bundled_libs(work_dir)
            (work_dir / "artifacts" / "recon_elf.log").write_text(log_text, encoding="utf-8")
            artifact_refs.append("artifacts/recon_elf.log")

    state = ChallengeState(
        challenge_name=work_dir.name,
        category=final_category,
        target=info,
        stage="recon",
    )
    save_state(work_dir, state)

    if web_url:
        try:
            record_soft404_baseline(work_dir, web_url)
            state = ChallengeState.model_validate_json((work_dir / "state.json").read_text(encoding="utf-8"))
        except Exception as exc:
            (work_dir / "artifacts" / "recon_web_error.log").write_text(str(exc), encoding="utf-8")

    save_graph(
        work_dir,
        ExplorationGraph(
            nodes=[
                GraphNode(
                    id="N0",
                    hypothesis=f"Auto-routed as {final_category} (skills={route['recommended_skills']}); identify bug and verify prerequisites",
                    status="open",
                    artifact_refs=artifact_refs,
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
    ap = argparse.ArgumentParser(description="Initialize CTF workspace with auto-routing, deterministic recon, and git repo")
    ap.add_argument("--work", type=Path, default=Path.cwd())
    ap.add_argument("--target", type=str, default=None)
    ap.add_argument("--category", choices=["pwn", "rev", "pcap", "crypto", "web", "misc"], default=None)
    ap.add_argument("--remote", type=str, default=None)
    ap.add_argument("--url", type=str, default=None, help="Target web URL (triggers Step-0 soft-404 baseline)")
    args = ap.parse_args()
    state = init_challenge(args.work, args.target, args.category, args.remote, args.url)
    print(state.model_dump_json(indent=2))


if __name__ == "__main__":
    main()

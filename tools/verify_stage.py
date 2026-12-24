#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from tools.blackboard import (
    Stage,
    VerifiedFact,
    load_graph,
    load_state,
    save_graph,
    save_state,
    upsert_graph_node,
)


def verify_run(
    work_dir: Path,
    stage: Stage,
    script: Path,
    claim: str,
    expect_regex: str | None = None,
    check_page_aligned_hex: bool = False,
    timeout: int = 30,
    allow_skip_reason: str | None = None,
    node_id: str | None = None,
) -> dict:
    work_dir = work_dir.resolve()
    state = load_state(work_dir)

    # Prerequisite gate: PIE target requires verified leak before exploit stage
    if stage == "exploit" and "PIE" in state.target.protections:
        has_leak = any(f.stage == "leak" for f in state.verified_facts)
        if not has_leak and not allow_skip_reason:
            raise RuntimeError(
                "GATE BLOCKED: PIE is enabled on target and no 'leak' fact is verified in state.json. "
                "Verify a leak script first or pass --allow-skip-reason."
            )

    script_path = script if script.is_absolute() else (work_dir / script)
    if not script_path.exists():
        raise FileNotFoundError(f"Script not found: {script_path}")

    proc = subprocess.run(
        [sys.executable, str(script_path)],
        cwd=work_dir,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    combined = proc.stdout + ("\n[stderr]\n" + proc.stderr if proc.stderr else "")
    log_path = work_dir / "artifacts" / f"verify_{stage}_{int(time.time())}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(combined, encoding="utf-8")

    if proc.returncode != 0:
        raise RuntimeError(f"Stage '{stage}' failed (exit {proc.returncode}). Log: {log_path}\n{combined[-500:]}")
    if expect_regex and not re.search(expect_regex, combined):
        raise RuntimeError(f"Output did not match regex '{expect_regex}'. Log: {log_path}")
    if check_page_aligned_hex and not re.search(r"0x[0-9a-fA-F]+000\b", combined):
        raise RuntimeError(f"No page-aligned hex base (0x...000) found in output. Log: {log_path}")

    fact_id = f"F{len(state.verified_facts) + 1}"
    state.verified_facts.append(
        VerifiedFact(
            id=fact_id,
            stage=stage,
            claim=claim + (f" [skip note: {allow_skip_reason}]" if allow_skip_reason else ""),
            proof_script=str(script_path.relative_to(work_dir)),
            observed_output=combined.strip()[:400],
        )
    )
    state.stage = stage
    save_state(work_dir, state)

    if node_id:
        upsert_graph_node(
            work_dir,
            node_id=node_id,
            hypothesis=claim,
            status="verified",
            reason=f"Verified by {script_path.name}",
            artifact_refs=[str(log_path.relative_to(work_dir))],
        )

    subprocess.run(["git", "add", "-A"], cwd=work_dir, check=True)
    subprocess.run(
        ["git", "commit", "-q", "--allow-empty", "-m", f"stage({stage}): verified {script_path.name}"],
        cwd=work_dir,
        check=True,
    )
    sha = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=work_dir, text=True).strip()
    state.last_good_commit = sha
    save_state(work_dir, state)
    subprocess.run(["git", "add", "state.json"], cwd=work_dir, check=True)
    subprocess.run(["git", "commit", "-q", "--amend", "--no-edit"], cwd=work_dir, check=True)
    return {"passed": True, "fact_id": fact_id, "commit": sha, "log": str(log_path.relative_to(work_dir))}


def rewind_workspace(work_dir: Path, node_id: str, reason: str, target_sha: str | None = None) -> str:
    work_dir = work_dir.resolve()
    state = load_state(work_dir)
    sha = target_sha or state.last_good_commit
    if not sha:
        raise RuntimeError("No last_good_commit recorded in state.json")

    # Preserve exploration graph & immutable archive across git reset
    upsert_graph_node(work_dir, node_id=node_id, hypothesis=f"Abandoned branch {node_id}", status="rejected", reason=reason)
    saved_graph = load_graph(work_dir)

    archive_src = work_dir / "artifacts" / "archive"
    with tempfile.TemporaryDirectory() as tmp:
        tmp_archive = Path(tmp) / "archive"
        if archive_src.exists():
            shutil.copytree(archive_src, tmp_archive)
        subprocess.run(["git", "reset", "--hard", "-q", sha], cwd=work_dir, check=True)
        subprocess.run(["git", "clean", "-fd", "-q"], cwd=work_dir, check=True)
        if tmp_archive.exists():
            archive_src.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(tmp_archive, archive_src, dirs_exist_ok=True)
        save_graph(work_dir, saved_graph)

    return sha


def main() -> None:
    ap = argparse.ArgumentParser(description="Stage verification gate and git checkpoint/rewind helper")
    ap.add_argument("--work", type=Path, default=Path.cwd())
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--stage", choices=["poc", "leak", "primitive", "exploit", "solved"], required=True)
    p_run.add_argument("--script", type=Path, required=True)
    p_run.add_argument("--claim", required=True)
    p_run.add_argument("--expect-regex", default=None)
    p_run.add_argument("--check-page-aligned-hex", action="store_true")
    p_run.add_argument("--timeout", type=int, default=30)
    p_run.add_argument("--allow-skip-reason", default=None)
    p_run.add_argument("--node", default=None)

    p_rew = sub.add_parser("rewind")
    p_rew.add_argument("--node", required=True)
    p_rew.add_argument("--reason", required=True)
    p_rew.add_argument("--to", default=None)

    args = ap.parse_args()
    if args.cmd == "run":
        res = verify_run(
            work_dir=args.work,
            stage=args.stage,
            script=args.script,
            claim=args.claim,
            expect_regex=args.expect_regex,
            check_page_aligned_hex=args.check_page_aligned_hex,
            timeout=args.timeout,
            allow_skip_reason=args.allow_skip_reason,
            node_id=args.node,
        )
        print(res)
    elif args.cmd == "rewind":
        sha = rewind_workspace(args.work, args.node, args.reason, args.to)
        print(f"Rewound to {sha} (preserved graph.json rejected node {args.node} and artifacts/archive/)")


if __name__ == "__main__":
    main()

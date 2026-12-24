#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Any


def _extract_tool_call_ids(msg: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    if msg.get("role") == "assistant":
        for tc in msg.get("tool_calls") or []:
            if "id" in tc:
                ids.append(str(tc["id"]))
        content = msg.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_use" and "id" in block:
                    ids.append(str(block["id"]))
    return ids


def _extract_tool_result_ids(msg: dict[str, Any]) -> list[str]:
    if msg.get("role") == "tool" and "tool_call_id" in msg:
        return [str(msg["tool_call_id"])]
    content = msg.get("content")
    if msg.get("role") == "user" and isinstance(content, list):
        return [
            str(b["tool_use_id"])
            for b in content
            if isinstance(b, dict) and b.get("type") == "tool_result" and "tool_use_id" in b
        ]
    return []


def validate_messages(messages: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    if not isinstance(messages, list):
        return ["transcript root must be a JSON array"]
    pending: set[str] = set()
    for idx, msg in enumerate(messages):
        if not isinstance(msg, dict) or "role" not in msg:
            errors.append(f"index {idx}: invalid message object")
            continue
        res_ids = _extract_tool_result_ids(msg)
        if res_ids:
            for rid in res_ids:
                if rid not in pending:
                    errors.append(f"index {idx}: orphaned tool result id={rid}")
                else:
                    pending.discard(rid)
            continue
        if pending:
            errors.append(f"index {idx}: unresolved tool_call ids before next turn: {sorted(pending)}")
            pending.clear()
        for cid in _extract_tool_call_ids(msg):
            pending.add(cid)
    if pending:
        errors.append(f"end of transcript: unresolved tool_call ids: {sorted(pending)}")
    return errors


def safe_prune(path: Path, drop_start: int, drop_end: int, note: str | None = None) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    backup = path.with_suffix(".last_good.json")
    shutil.copy2(path, backup)

    start = max(0, drop_start)
    end = min(len(messages) - 1, drop_end)

    # Expand bounds so we never split (assistant tool_call + tool_result) pairs
    while start > 0 and _extract_tool_result_ids(messages[start]):
        start -= 1
    while end + 1 < len(messages) and _extract_tool_result_ids(messages[end + 1]):
        end += 1

    edited = messages[:start]
    if note:
        edited.append({"role": "user", "content": f"[Folded turns {start}-{end}]: {note}"})
    edited.extend(messages[end + 1 :])

    errors = validate_messages(edited)
    if errors:
        shutil.copy2(backup, path)
        raise ValueError("Validation failed (rolled back): " + "; ".join(errors))

    path.write_text(json.dumps(edited, indent=2) + "\n", encoding="utf-8")
    return edited


def patch_worker(path: Path, truncate_at: int, inject_user: str) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    backup = path.with_suffix(".last_good.json")
    shutil.copy2(path, backup)

    cut = max(1, min(truncate_at, len(messages)))
    while cut > 1 and (_extract_tool_call_ids(messages[cut - 1]) or _extract_tool_result_ids(messages[cut - 1])):
        if _extract_tool_result_ids(messages[cut - 1]):
            break
        cut -= 1

    edited = messages[:cut] + [{"role": "user", "content": inject_user}]
    errors = validate_messages(edited)
    if errors:
        shutil.copy2(backup, path)
        raise ValueError("Worker patch validation failed (rolled back): " + "; ".join(errors))

    path.write_text(json.dumps(edited, indent=2) + "\n", encoding="utf-8")
    return edited


def main() -> None:
    ap = argparse.ArgumentParser(description="Safe transcript.json validator, pruner, and worker patcher")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate")
    p_val.add_argument("path", type=Path)

    p_prune = sub.add_parser("prune")
    p_prune.add_argument("path", type=Path)
    p_prune.add_argument("--drop-start", type=int, required=True)
    p_prune.add_argument("--drop-end", type=int, required=True)
    p_prune.add_argument("--note", type=str, default=None)

    p_patch = sub.add_parser("patch-worker")
    p_patch.add_argument("path", type=Path)
    p_patch.add_argument("--truncate-at", type=int, required=True)
    p_patch.add_argument("--inject-user", type=str, required=True)

    args = ap.parse_args()
    if args.cmd == "validate":
        msgs = json.loads(args.path.read_text(encoding="utf-8"))
        errs = validate_messages(msgs)
        if errs:
            print("INVALID:\n" + "\n".join(errs), file=sys.stderr)
            sys.exit(1)
        print(f"OK ({len(msgs)} messages)")
    elif args.cmd == "prune":
        edited = safe_prune(args.path, args.drop_start, args.drop_end, args.note)
        print(f"Pruned cleanly -> {len(edited)} messages remaining")
    elif args.cmd == "patch-worker":
        edited = patch_worker(args.path, args.truncate_at, args.inject_user)
        print(f"Patched worker cleanly -> {len(edited)} messages")


if __name__ == "__main__":
    main()

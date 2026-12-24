#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

# Match ONLY URL path + query (never hostname!) to avoid false triggers like verify.example.com
URL_SURFACE_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:[?&](?:url|next|redirect|dest|callback|return_to|uri|fetch)=)", re.I), "ssrf-or-redirect"),
    (re.compile(r"/graphql\b|[?&]query=", re.I), "graphql"),
    (re.compile(r"/api/(?:v\d+/)?(?:users?|orders?|accounts?|invoices?)/[^/?]+|[?&](?:user_id|account_id|id)=\d+", re.I), "idor"),
    (re.compile(r"/(?:login|signin|auth|oauth|token|sso|reset|verify)\b", re.I), "auth-session"),
    (re.compile(r"[?&](?:file|path|template|page|include|download|doc)=", re.I), "lfi-or-ssti"),
    (re.compile(r"/(?:upload|import|avatar|attachments?)\b", re.I), "file-upload"),
    (re.compile(r"[?&](?:q|search|filter|sort|order|category)=", re.I), "sqli-or-xss"),
]

CRYPTO_HINTS = re.compile(
    r"\b(?:from\s+Crypto|import\s+Crypto|pow\s*\([^,]+,\s*[^,]+,\s*[^)]+\)|getPrime|bytes_to_long|long_to_bytes|AES|RSA|ECDSA|sage)\b"
)
WEB_FILES = {"app.py", "server.py", "server.js", "index.js", "index.php", "main.go", "package.json", "requirements.txt", "docker-compose.yml"}
RE_TOOLS = ("idb", "r2", "gdb", "objdump", "tshark", "jadx", "frida", "patchelf", "ropper", "tmux", "freehand", "claude")


def classify_url(url: str) -> list[str]:
    parts = urlsplit(url)
    path_and_query = parts.path + (f"?{parts.query}" if parts.query else "")
    hits: list[str] = []
    for pattern, label in URL_SURFACE_RULES:
        if pattern.search(path_and_query):
            hits.append(label)
    return sorted(set(hits))


def detect_available_tools() -> list[str]:
    return [t for t in RE_TOOLS if shutil.which(t)]


def inspect_workspace(work_dir: Path, web_url: str | None = None) -> dict[str, Any]:
    work_dir = work_dir.resolve()
    elfs: list[str] = []
    pcaps: list[str] = []
    crypto_files: list[str] = []
    web_files: list[str] = []
    apks: list[str] = []

    skip_dirs = {".git", "artifacts", "scripts", "__pycache__", ".venv", "node_modules"}
    for p in sorted(work_dir.rglob("*")):
        if not p.is_file() or any(part in skip_dirs for part in p.parts):
            continue
        rel = str(p.relative_to(work_dir))
        low_name = p.name.lower()
        if p.suffix.lower() in (".pcap", ".pcapng"):
            pcaps.append(rel)
            continue
        if p.suffix.lower() in (".apk", ".jar", ".dex"):
            apks.append(rel)
            continue
        if low_name in WEB_FILES or p.suffix.lower() in (".php", ".html", ".jsp", ".ejs", ".jinja2"):
            web_files.append(rel)
        try:
            head = p.read_bytes()[:4]
        except OSError:
            continue
        if head == b"\x7fELF" and not re.search(r"(?:libc|ld-).*\.so", low_name):
            elfs.append(rel)
            continue
        if p.suffix.lower() in (".py", ".sage"):
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")[:8192]
                if CRYPTO_HINTS.search(text):
                    crypto_files.append(rel)
            except OSError:
                pass

    category = "misc"
    skills: list[str] = []
    primary_target: str | None = None

    if web_url or web_files:
        category = "web"
        skills.append("web-ctf")
        primary_target = web_url or (web_files[0] if web_files else None)
    elif pcaps:
        category = "pcap"
        skills.append("pcap-net")
        primary_target = pcaps[0]
    elif crypto_files and not elfs:
        category = "crypto"
        skills.append("crypto")
        primary_target = crypto_files[0]
    elif elfs:
        # Both pwn and rev start with an ELF; provide both skills so agent decides after triage
        category = "pwn"
        skills.extend(["pwn-elf", "rev-bin"])
        primary_target = elfs[0]
    elif apks:
        category = "rev"
        skills.append("rev-bin")
        primary_target = apks[0]

    url_signals = classify_url(web_url) if web_url else []
    return {
        "category": category,
        "primary_target": primary_target,
        "recommended_skills": skills,
        "available_tools": detect_available_tools(),
        "url_signals": url_signals,
        "detected_files": {
            "elfs": elfs[:10],
            "pcaps": pcaps[:10],
            "crypto": crypto_files[:10],
            "web": web_files[:10],
            "apks": apks[:10],
        },
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Zero-LLM challenge router and URL path+query classifier")
    ap.add_argument("--work", type=Path, default=Path.cwd())
    ap.add_argument("--url", default=None)
    args = ap.parse_args()
    print(json.dumps(inspect_workspace(args.work, args.url), indent=2))


if __name__ == "__main__":
    main()

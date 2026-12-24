#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import re
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from tools.auto_route import classify_url
from tools.blackboard import load_state, save_state, utc_now

MAX_INLINE_BODY = 6144
MAX_LEDGER_BODY = 262144
BAD_AUTHORITY_RE = re.compile(r"[\\\s{}\[\]\x00-\x1f\x7f]")


def validate_url(url: str, allow_hosts: list[str] | None = None) -> str:
    """Fail-closed URL/authority check (blocks bad schemes, backslash authority confusion, globbing)."""
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Rejected URL scheme '{parts.scheme}' (only http/https allowed)")
    if not parts.netloc or BAD_AUTHORITY_RE.search(parts.netloc):
        raise ValueError(f"Rejected malformed or ambiguous URL authority: {parts.netloc!r}")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError(f"Missing hostname in URL: {url}")
    if allow_hosts:
        allowed = False
        for rule in allow_hosts:
            r = rule.strip().lower()
            if r.startswith(".") and (host == r[1:] or host.endswith(r)):
                allowed = True
                break
            if host == r:
                allowed = True
                break
        if not allowed:
            raise ValueError(f"Out-of-scope host '{host}' (allowed: {allow_hosts})")
    return url.strip()


def _cookie_path(work_dir: Path) -> Path:
    return work_dir / "artifacts" / "cookies.json"


def _ledger_path(work_dir: Path) -> Path:
    return work_dir / "artifacts" / "http_ledger.jsonl"


def _load_cookies(work_dir: Path) -> httpx.Cookies:
    jar = httpx.Cookies()
    p = _cookie_path(work_dir)
    if p.exists():
        for item in json.loads(p.read_text(encoding="utf-8")):
            jar.set(item["name"], item["value"], domain=item.get("domain", ""), path=item.get("path", "/"))
    return jar


def _save_cookies(work_dir: Path, jar: httpx.Cookies) -> None:
    p = _cookie_path(work_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    items = [
        {"name": c.name, "value": c.value, "domain": c.domain or "", "path": c.path or "/"}
        for c in jar.jar
    ]
    p.write_text(json.dumps(items, indent=2) + "\n", encoding="utf-8")


def _append_ledger(work_dir: Path, record: dict[str, Any]) -> None:
    p = _ledger_path(work_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def _body_hash(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:16]


def send_request(
    work_dir: Path,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    data: str | None = None,
    json_body: Any | None = None,
    follow_redirects: bool = True,
    max_hops: int = 10,
    allow_hosts: list[str] | None = None,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    work_dir = work_dir.resolve()
    current_url = validate_url(url, allow_hosts=allow_hosts)
    jar = _load_cookies(work_dir)
    if cookies:
        host = urlsplit(current_url).hostname or ""
        for k, v in cookies.items():
            jar.set(k, v, domain=host, path="/")

    req_headers = dict(headers or {})
    hops: list[dict[str, Any]] = []
    cur_method = method.upper()
    cur_data = data
    cur_json = json_body

    with httpx.Client(cookies=jar, follow_redirects=False, timeout=timeout_s) as client:
        for _ in range(max_hops + 1):
            resp = client.request(cur_method, current_url, headers=req_headers, content=cur_data, json=cur_json)
            loc = resp.headers.get("location")
            hops.append({"url": current_url, "status": resp.status_code, "location": loc})
            if follow_redirects and loc and resp.status_code in (301, 302, 303, 307, 308):
                next_url = validate_url(urljoin(current_url, loc), allow_hosts=allow_hosts)
                if resp.status_code in (301, 302, 303):
                    cur_method = "GET"
                    cur_data = None
                    cur_json = None
                current_url = next_url
                continue
            break
        _save_cookies(work_dir, client.cookies)

    raw_bytes = resp.content
    bhash = _body_hash(raw_bytes)
    body_text = raw_bytes[:MAX_LEDGER_BODY].decode("utf-8", errors="replace")

    state = load_state(work_dir)
    matches_soft404 = False
    base = state.target.soft404_baseline
    if base and base.get("host") == (urlsplit(current_url).hostname or "").lower():
        for sample in base.get("samples", []):
            if sample.get("status") == resp.status_code and (
                sample.get("body_hash") == bhash or sample.get("byte_len") == len(raw_bytes)
            ):
                matches_soft404 = True
                break

    req_id = f"http_{uuid.uuid4().hex[:8]}"
    record = {
        "id": req_id,
        "timestamp": utc_now(),
        "method": method.upper(),
        "initial_url": url,
        "final_url": current_url,
        "hops": hops,
        "status": resp.status_code,
        "byte_len": len(raw_bytes),
        "body_hash": bhash,
        "matches_soft404": matches_soft404,
        "req_headers": req_headers,
        "resp_headers": dict(resp.headers),
        "cookies_after": [f"{c.name}={c.value}" for c in jar.jar],
        "body": body_text,
    }
    _append_ledger(work_dir, record)

    preview = body_text if len(body_text) <= MAX_INLINE_BODY else (
        body_text[:2500] + f"\n...[truncated, full body in artifacts/http_ledger.jsonl id={req_id}]...\n" + body_text[-1500:]
    )
    return {
        "id": req_id,
        "status": resp.status_code,
        "final_url": current_url,
        "hops": hops,
        "byte_len": len(raw_bytes),
        "body_hash": bhash,
        "matches_soft404": matches_soft404,
        "set_cookies": resp.headers.get_list("set-cookie"),
        "content_type": resp.headers.get("content-type", ""),
        "body_preview": preview,
    }


def record_soft404_baseline(work_dir: Path, base_url: str, allow_hosts: list[str] | None = None) -> dict[str, Any]:
    work_dir = work_dir.resolve()
    clean_base = validate_url(base_url, allow_hosts=allow_hosts).rstrip("/")
    host = (urlsplit(clean_base).hostname or "").lower()
    samples = []
    for _ in range(2):
        bogus = f"{clean_base}/__soft404_probe_{uuid.uuid4().hex[:10]}"
        res = send_request(work_dir, "GET", bogus, follow_redirects=False, allow_hosts=allow_hosts)
        samples.append({"url": bogus, "status": res["status"], "byte_len": res["byte_len"], "body_hash": res["body_hash"]})

    is_soft404 = any(s["status"] == 200 for s in samples)
    baseline = {"host": host, "is_soft404_spa": is_soft404, "samples": samples}
    state = load_state(work_dir)
    state.target.web_url = clean_base
    state.target.soft404_baseline = baseline
    save_state(work_dir, state)
    return baseline


def _json_path_get(obj: Any, dotted_path: str) -> tuple[bool, Any]:
    cur = obj
    for part in dotted_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def diff_ledger_entries(work_dir: Path, control_id: str, test_id: str, json_key: str | None = None) -> dict[str, Any]:
    p = _ledger_path(work_dir)
    if not p.exists():
        raise FileNotFoundError("No artifacts/http_ledger.jsonl found")
    by_id: dict[str, dict[str, Any]] = {}
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rec = json.loads(line)
            by_id[rec["id"]] = rec
    if control_id not in by_id or test_id not in by_id:
        raise KeyError(f"Could not find both ids ({control_id}, {test_id}) in http_ledger.jsonl")

    ctrl, test = by_id[control_id], by_id[test_id]
    same_body = ctrl["body_hash"] == test["body_hash"]
    status_changed = ctrl["status"] != test["status"]

    json_check: dict[str, Any] | None = None
    if json_key:
        try:
            c_obj = json.loads(ctrl["body"])
        except Exception:
            c_obj = None
        try:
            t_obj = json.loads(test["body"])
        except Exception:
            t_obj = None
        c_ok, c_val = _json_path_get(c_obj, json_key) if c_obj is not None else (False, None)
        t_ok, t_val = _json_path_get(t_obj, json_key) if t_obj is not None else (False, None)
        json_check = {
            "key": json_key,
            "control_present": c_ok,
            "test_present": t_ok,
            "changed": (c_ok != t_ok) or (c_val != t_val),
        }

    # False-positive guard: status-only diff with byte-identical body or soft-404 match is NOT confirmed
    confirmed_diff = (not same_body) and (not test.get("matches_soft404", False))
    if json_check is not None:
        confirmed_diff = confirmed_diff and json_check["test_present"] and json_check["changed"]

    return {
        "control_id": control_id,
        "test_id": test_id,
        "status_control": ctrl["status"],
        "status_test": test["status"],
        "status_changed": status_changed,
        "same_body_hash": same_body,
        "test_matches_soft404": test.get("matches_soft404", False),
        "byte_delta": test["byte_len"] - ctrl["byte_len"],
        "json_check": json_check,
        "meaningful_diff": confirmed_diff,
    }


def surface_probe(work_dir: Path, url: str, allow_hosts: list[str] | None = None) -> dict[str, Any]:
    res = send_request(work_dir, "GET", url, allow_hosts=allow_hosts)
    body = res["body_preview"]
    links = sorted(set(re.findall(r"""(?:href|src|action)=["']([^"'#]+)["']""", body, re.I)))[:40]
    inputs = sorted(set(re.findall(r"""<input[^>]+name=["']([^"']+)["']""", body, re.I)))[:30]
    signals: dict[str, list[str]] = {}
    for link in links:
        full = urljoin(res["final_url"], link)
        hits = classify_url(full)
        if hits:
            signals[full] = hits
    return {
        "req_id": res["id"],
        "status": res["status"],
        "matches_soft404": res["matches_soft404"],
        "set_cookies": res["set_cookies"],
        "form_inputs": inputs,
        "discovered_links": links,
        "url_surface_signals": signals,
        "reminder": "Also inspect cookies, custom headers, non-GET verbs, and JS bundles—not just HTML forms.",
    }


def _parse_kv(items: list[str] | None, sep: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or []:
        if sep in item:
            k, v = item.split(sep, 1)
            out[k.strip()] = v.strip()
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="Stateful web CTF tool: cookie jar, raw HTTP ledger, soft-404 baseline, and FP-safe diff")
    ap.add_argument("--work", type=Path, default=Path.cwd())
    ap.add_argument("--allow-host", action="append", default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_base = sub.add_parser("baseline", help="Step-0 soft-404 baseline on host")
    p_base.add_argument("url")

    p_req = sub.add_parser("req", help="Send HTTP request using persistent cookie jar & raw ledger")
    p_req.add_argument("method")
    p_req.add_argument("url")
    p_req.add_argument("-H", "--header", action="append", default=[])
    p_req.add_argument("-c", "--cookie", action="append", default=[])
    p_req.add_argument("-d", "--data", default=None)
    p_req.add_argument("--json-data", default=None)
    p_req.add_argument("--no-follow", action="store_true")

    p_diff = sub.add_parser("diff", help="Compare control vs test response from http_ledger.jsonl")
    p_diff.add_argument("--control-id", required=True)
    p_diff.add_argument("--test-id", required=True)
    p_diff.add_argument("--json-key", default=None, help="Dot-path JSON key to verify via real JSON parsing")

    p_surf = sub.add_parser("surface", help="Extract links, form inputs, cookies, and path+query surface signals")
    p_surf.add_argument("url")

    args = ap.parse_args()
    if args.cmd == "baseline":
        print(json.dumps(record_soft404_baseline(args.work, args.url, args.allow_host), indent=2))
    elif args.cmd == "req":
        jbody = json.loads(args.json_data) if args.json_data else None
        out = send_request(
            args.work,
            args.method,
            args.url,
            headers=_parse_kv(args.header, ":"),
            cookies=_parse_kv(args.cookie, "="),
            data=args.data,
            json_body=jbody,
            follow_redirects=not args.no_follow,
            allow_hosts=args.allow_host,
        )
        print(json.dumps(out, indent=2))
    elif args.cmd == "diff":
        print(json.dumps(diff_ledger_entries(args.work, args.control_id, args.test_id, args.json_key), indent=2))
    elif args.cmd == "surface":
        print(json.dumps(surface_probe(args.work, args.url, args.allow_host), indent=2))


if __name__ == "__main__":
    main()

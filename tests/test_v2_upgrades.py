from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from tools.auto_route import classify_url, inspect_workspace
from tools.chat import run_autonomous
from tools.init_challenge import init_challenge
from tools.models import ModelProfile
from tools.re_ctl import grep_strings
from tools.web_ctl import diff_ledger_entries, record_soft404_baseline, send_request, validate_url


def _start_mock_web() -> tuple[HTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/login":
                self.send_response(200)
                self.send_header("Set-Cookie", "session=user_ok; Path=/")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True}).encode())
                return
            if self.path == "/secret":
                cookie = self.headers.get("Cookie", "")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if "session=user_ok" in cookie:
                    self.wfile.write(json.dumps({"flag": "CTF{cookie_persisted}"}).encode())
                else:
                    # Substring trap: mentions "flag" inside an error message, NOT as a JSON key!
                    self.wfile.write(json.dumps({"error": "login required to view flag"}).encode())
                return
            # Soft-404 SPA shell: returns 200 OK with identical body for unknown routes
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>SPA Shell</body></html>")

        def log_message(self, format: str, *args) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{port}"


def test_url_classifier_ignores_hostname() -> None:
    # Hostname containing 'verify' or 'graphql' must NOT false-trigger
    assert classify_url("https://verify.graphql.example.com/about") == []
    assert "graphql" in classify_url("https://app.example.com/graphql")
    assert "ssrf-or-redirect" in classify_url("https://app.example.com/go?next=https://x")
    assert "idor" in classify_url("https://app.example.com/api/v1/users/42")


def test_web_ctl_scope_soft404_cookies_and_json_diff(tmp_path: Path) -> None:
    # Fail-closed authority checks
    with pytest.raises(ValueError, match="scheme"):
        validate_url("javascript://alert(1)")
    with pytest.raises(ValueError, match="authority"):
        validate_url("http://evil.com\\@allowed.local/")
    with pytest.raises(ValueError, match="Out-of-scope"):
        validate_url("http://other.local/a", allow_hosts=["127.0.0.1"])

    server, base = _start_mock_web()
    try:
        init_challenge(tmp_path, web_url=base)
        base_info = record_soft404_baseline(tmp_path, base, allow_hosts=["127.0.0.1"])
        assert base_info["is_soft404_spa"] is True

        # Bogus route must be flagged as matching soft-404
        spa_hit = send_request(tmp_path, "GET", f"{base}/admin-does-not-exist", allow_hosts=["127.0.0.1"])
        assert spa_hit["matches_soft404"] is True

        # Unauthenticated /secret has substring "flag" inside "error", not top-level key "flag"
        ctrl = send_request(tmp_path, "GET", f"{base}/secret", allow_hosts=["127.0.0.1"])
        assert ctrl["matches_soft404"] is False

        # Login sets cookie in persistent jar; subsequent /secret automatically sends it
        _ = send_request(tmp_path, "GET", f"{base}/login", allow_hosts=["127.0.0.1"])
        authed = send_request(tmp_path, "GET", f"{base}/secret", allow_hosts=["127.0.0.1"])

        diff = diff_ledger_entries(tmp_path, ctrl["id"], authed["id"], json_key="flag")
        assert diff["meaningful_diff"] is True
        assert diff["json_check"]["control_present"] is False
        assert diff["json_check"]["test_present"] is True
    finally:
        server.shutdown()


def test_auto_route_and_re_strings(tmp_path: Path) -> None:
    sample = tmp_path / "chal.py"
    sample.write_text("from Crypto.Util.number import getPrime\np = getPrime(512)\n", encoding="utf-8")
    route = inspect_workspace(tmp_path)
    assert route["category"] == "crypto"
    assert "crypto" in route["recommended_skills"]

    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"\x00\x00SECRET_MARKER_999\x00\x00other_text\x00")
    out = grep_strings(tmp_path, blob, pattern="SECRET_MARKER")
    assert "SECRET_MARKER_999" in out


def test_autonomous_loop_runs_without_human_prompts(tmp_path: Path) -> None:
    init_challenge(tmp_path, category="misc")
    queue = [
        {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Checking workspace files first.",
                    "tool_calls": [{
                        "id": "call_a1",
                        "type": "function",
                        "function": {"name": "bash", "arguments": json.dumps({"command": "echo auto_ok"})},
                    }],
                }
            }],
            "usage": {"total_tokens": 30},
        },
        {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "[SOLVED] Verified auto_ok.",
                }
            }],
            "usage": {"total_tokens": 20},
        },
    ]

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            body = json.dumps(queue.pop(0)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        prof = ModelProfile(backend="openai-compat", base_url=f"http://127.0.0.1:{port}/v1", model="mock")
        res = run_autonomous(tmp_path, "mock_orch", prof, goal="Verify auto mode", max_turns=5)
    finally:
        server.shutdown()

    assert res["status"] == "solved"
    assert res["turns"] == 2

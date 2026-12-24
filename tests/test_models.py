from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from tools.init_challenge import init_challenge
from tools.models import resolve_profile
from tools.worker import run_worker


def _start_mock_llm(reply_text: str) -> tuple[HTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [{
                            "id": "fin_1",
                            "type": "function",
                            "function": {
                                "name": "finish",
                                "arguments": json.dumps({
                                    "status": "success",
                                    "summary": reply_text,
                                    "verified_claims": ["fallback succeeded"],
                                    "artifact_refs": [],
                                    "next_recommendation": "continue",
                                }),
                            },
                        }],
                    }
                }],
                "usage": {"total_tokens": 20},
            }).encode("utf-8")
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
    return server, f"http://127.0.0.1:{port}/v1"


def test_qwen_env_overrides(monkeypatch) -> None:
    monkeypatch.setenv("QWEN_API_BASE", "https://my-qwen.example/v1/")
    monkeypatch.setenv("QWEN_API_KEY", "sk-qwen-test")
    monkeypatch.setenv("QWEN_MODEL", "qwen4-35b-a3b-q4")

    name, prof, _ = resolve_profile("orchestrator")
    assert name == "qwen_api"
    assert prof.resolved_base_url() == "https://my-qwen.example/v1"
    assert prof.resolved_api_key() == "sk-qwen-test"
    assert prof.resolved_model() == "qwen4-35b-a3b-q4"


def test_claude_cli_auto_fallback_to_qwen(tmp_path: Path) -> None:
    init_challenge(tmp_path, category="pwn")
    server, url = _start_mock_llm("Handled cleanly by fallback Qwen model")
    cfg = tmp_path / "models.json"
    cfg.write_text(json.dumps({
        "roles": {"consultant": "claude_pro", "fallback": "qwen_api"},
        "profiles": {
            "claude_pro": {
                "backend": "claude-cli",
                "claude_bin": "nonexistent_claude_binary_xyz",
                "fallback_profile": "qwen_api",
            },
            "qwen_api": {
                "backend": "openai-compat",
                "base_url": url,
                "model": "qwen4-35b-a3b-q4",
            },
        },
    }), encoding="utf-8")

    try:
        res = run_worker(
            tmp_path,
            goal="Check fallback",
            stage="recon",
            profile="consultant",
            registry_path=cfg,
        )
    finally:
        server.shutdown()

    assert res["status"] == "success"
    assert res["profile"] == "qwen_api"
    assert "fallback Qwen" in res["summary"]

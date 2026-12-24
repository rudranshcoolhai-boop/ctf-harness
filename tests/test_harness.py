from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from tools.blackboard import load_graph, load_state, save_state
from tools.init_challenge import init_challenge
from tools.transcript_edit import patch_worker, safe_prune, validate_messages
from tools.verify_stage import rewind_workspace, verify_run
from tools.worker import run_worker


def _start_mock_llm(responses: list[dict]) -> tuple[HTTPServer, str]:
    queue = list(responses)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            reply = queue.pop(0) if queue else {
                "choices": [{"message": {"role": "assistant", "content": "done"}}],
                "usage": {"total_tokens": 10},
            }
            body = json.dumps(reply).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}/v1"


def test_stage_gates_and_rewind_preserves_graph(tmp_path: Path) -> None:
    state = init_challenge(tmp_path, category="pwn")
    state.target.protections = ["PIE", "NX"]
    save_state(tmp_path, state)

    exploit_script = tmp_path / "scripts" / "03_exploit.py"
    exploit_script.write_text("print('FLAG{ok}')\n", encoding="utf-8")

    # Gate must block exploit when PIE is active and no leak is verified
    with pytest.raises(RuntimeError, match="GATE BLOCKED"):
        verify_run(tmp_path, "exploit", exploit_script, "Get flag")

    # Verify leak with page-aligned hex
    leak_script = tmp_path / "scripts" / "02_leak.py"
    leak_script.write_text("print('PIE base = 0x555555554000')\n", encoding="utf-8")
    res = verify_run(tmp_path, "leak", leak_script, "Leak PIE base", check_page_aligned_hex=True, node_id="N1")
    assert res["passed"] is True

    # Simulate bad branch creating junk file + archive evidence, then rewind
    (tmp_path / "scripts" / "broken_heap.py").write_text("raise RuntimeError('corrupted')\n", encoding="utf-8")
    (tmp_path / "artifacts" / "archive" / "keep_me.log").write_text("important crash log\n", encoding="utf-8")

    rewind_workspace(tmp_path, node_id="N2", reason="UAF corrupted tcache before leak")
    assert not (tmp_path / "scripts" / "broken_heap.py").exists()
    assert (tmp_path / "artifacts" / "archive" / "keep_me.log").exists()
    graph = load_graph(tmp_path)
    n2 = next(n for n in graph.nodes if n.id == "N2")
    assert n2.status == "rejected"
    assert "tcache" in n2.reason


def test_worker_offload_dedup_and_restore(tmp_path: Path) -> None:
    init_challenge(tmp_path, category="rev")
    big_cmd = "python3 -c \"print('\\n'.join(f'line_{i:04d} ' + 'A'*60 for i in range(1, 201)))\""
    mock_responses = [
        {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "run_bash", "arguments": json.dumps({"command": big_cmd})},
                    }],
                }
            }],
            "usage": {"total_tokens": 50},
        },
        {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [{
                        "id": "call_2",
                        "type": "function",
                        "function": {
                            "name": "restore_artifact",
                            "arguments": json.dumps({"step_id": 1, "start_line": 42, "end_line": 43}),
                        },
                    }],
                }
            }],
            "usage": {"total_tokens": 40},
        },
        {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [{
                        "id": "call_3",
                        "type": "function",
                        "function": {"name": "run_bash", "arguments": json.dumps({"command": big_cmd})},
                    }],
                }
            }],
            "usage": {"total_tokens": 30},
        },
        {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [{
                        "id": "call_4",
                        "type": "function",
                        "function": {
                            "name": "finish",
                            "arguments": json.dumps({
                                "status": "success",
                                "summary": "Verified offload and restore",
                                "verified_claims": ["line_0042 extracted"],
                                "artifact_refs": [],
                                "next_recommendation": "Proceed to next stage",
                            }),
                        },
                    }],
                }
            }],
            "usage": {"total_tokens": 30},
        },
    ]

    server, url = _start_mock_llm(mock_responses)
    try:
        out = run_worker(tmp_path, goal="Test offload", stage="recon", base_url=url, api_key="test", model="mock")
    finally:
        server.shutdown()

    assert out["status"] == "success"
    transcript = json.loads((tmp_path / out["transcript_path"]).read_text(encoding="utf-8"))
    tool_msgs = [m["content"] for m in transcript if m.get("role") == "tool"]
    assert "OFFLOADED" in tool_msgs[0]
    assert "line_0042" in tool_msgs[1]
    assert "DUPLICATE output identical to step 1" in tool_msgs[2]


def test_worker_three_strike_watchdog(tmp_path: Path) -> None:
    init_challenge(tmp_path, category="pwn")
    fail_call = lambda idx: {
        "choices": [{
            "message": {
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": f"c_{idx}",
                    "type": "function",
                    "function": {
                        "name": "run_bash",
                        "arguments": json.dumps({"command": "python3 -c 'raise ValueError(\"SIGSEGV at RIP=0x41414141\")'"}),
                    },
                }],
            }
        }],
        "usage": {"total_tokens": 25},
    }
    server, url = _start_mock_llm([fail_call(1), fail_call(2), fail_call(3), fail_call(4)])
    try:
        out = run_worker(tmp_path, goal="Trigger watchdog", stage="poc", base_url=url, api_key="test", model="mock")
    finally:
        server.shutdown()

    assert out["status"] == "watchdog_abort"
    assert out["steps_used"] == 3


def test_transcript_safe_prune_and_worker_patch(tmp_path: Path) -> None:
    tpath = tmp_path / "transcript.json"
    msgs = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "start"},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "bash", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "t1", "content": "noisy output"},
        {"role": "assistant", "content": "found offset"},
    ]
    tpath.write_text(json.dumps(msgs), encoding="utf-8")
    assert validate_messages(msgs) == []

    # Trying to drop only index 3 (tool result) must automatically expand to include index 2 (its tool_call)
    edited = safe_prune(tpath, drop_start=3, drop_end=3, note="Offset verified = 132")
    assert validate_messages(edited) == []
    assert len(edited) == 4  # system, user, fold-note, final assistant

    # Patching worker transcript cleanly truncates and appends new user guidance
    patched = patch_worker(tpath, truncate_at=3, inject_user="Use offset 132 instead of 116")
    assert validate_messages(patched) == []
    assert patched[-1]["content"] == "Use offset 132 instead of 116"

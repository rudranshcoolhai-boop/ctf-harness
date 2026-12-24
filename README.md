# ctf-harness

An autonomous, multi-model CTF and security-engineering harness built around a **deterministic blackboard** (`state.json` + `graph.json`), **isolated worker execution**, and **false-positive-resistant tooling** for Pwn, Reverse Engineering, Web, PCAP, and Crypto challenges.

## Core Architecture

* **Zero-LLM Auto-Routing (`tools/auto_route.py`, `tools/init_challenge.py`):** Automatically detects challenge category, available local tools (`idb`, `r2`, `gdb`, `tshark`, `jadx`, `tmux`), binary protections, and recommended skills before spending any LLM tokens.

* **Structured Blackboard (`tools/blackboard.py`):** Persists verified milestones (`state.json`) and open/rejected hypotheses (`graph.json`) with atomic writes and Git checkpoints.

* **4-Tier Model Routing (`tools/models.py`):** Splits work across `orchestrator` (`t1`), `worker` (`t2`), `consultant` (`t3`), and `fallback` profiles—supporting any OpenAI-compatible API plus headless Claude Code Pro/Max CLI with automatic fallback on rate limits or refusals.

* **Stateful, Capped Tooling:**

  * `tools/web_ctl.py` — Step-0 soft-404 baseline, persistent cookie jar, append-only raw HTTP ledger (`artifacts/http_ledger.jsonl`), fail-closed URL/redirect scope guard, and JSON-parsed baseline-vs-exploit diffing.

  * `tools/re_ctl.py` — Function-at-a-time binary inspection (`functions`, `show`, `strings`) that auto-selects `idb` → `r2` → `objdump`/`nm` with 8 KB inline caps.

  * `tools/tmux_ctl.py` — Persistent interactive debugging sessions (`start`, `send`, `read`, `kill`) for GDB/pwndbg.

  * `tools/verify_stage.py` — Locks verified stages (`poc`, `leak`, `primitive`, `exploit`, `solved`) with Git commits and supports clean rewinds.

## Quickstart

### 1. Install Dependencies

```
cd /home/dva/losa/ctf-harness
uv sync

```

### 2. Configure Your API(s) & Tiers

Add any OpenAI-compatible API directly into the gitignored, `chmod 600` `models.json`:

```
# Tier 1 (Orchestrator — main planner/debugger)
uv run python3 -m tools.models add my_qwen \
  --url "https://your-qwen-endpoint/v1" \
  --model "qwen4-35b-a3b" \
  --key "sk-your-key" \
  --tier t1 --effort xhigh

# Tier 2 (Worker — fast/cheap subtask executor)
uv run python3 -m tools.models add my_worker \
  --url "https://api.deepseek.com/v1" \
  --model "deepseek-chat" \
  --key "sk-your-worker-key" \
  --tier t2 --effort high

# Inspect tiers and profiles (keys are automatically masked)
uv run python3 -m tools.models list

```

Alternatively, place environment variables in a gitignored `.env` file at the repo root (auto-loaded by `tools/models.py`):

```
QWEN_API_BASE=https://your-qwen-endpoint/v1
QWEN_API_KEY=sk-your-key
QWEN_MODEL=qwen4-35b-a3b

```

### 3. Run Against a Challenge

```
# Hands-free autonomous solve (auto-routes category, skills, and tools)
./start.sh /path/to/challenge --auto

# Autonomous Web challenge (automatically runs Step-0 soft-404 baseline)
./start.sh /path/to/web-chal --auto --url http://target:8000

# Interactive chat window (type /auto anytime to hand over control)
./start.sh /path/to/challenge

```

## Launch Modes (`./start.sh`)

```
./start.sh [challenge_dir] [mode] [--url http://...] [--goal "..."] [--profile <tier|name>] [--max-turns N]

```

| Flag | Description | 
| ----- | ----- | 
| `--auto` | Runs the hands-free autonomous orchestrator loop until `[SOLVED]`, `[BLOCKED]`, or `--max-turns`. | 
| `--freehand` | Launches the Freehand terminal UI (default when `freehand` is installed). | 
| `--web` | Launches the Freehand browser UI (`freehand web`). | 
| `--builtin` | Launches the built-in Python interactive chat (`tools/chat.py`) with `/auto`, `/state`, `/profile`, and `/prune`. | 
| `--claude` | Copies `AGENTS.md` to `CLAUDE.md` and launches interactive Claude Code CLI (unsets `ANTHROPIC_API_KEY` to use Pro/Max). | 

## Model Tiers & Switching

| Tier | Aliases | Role | 
| ----- | ----- | ----- | 
| **Orchestrator** | `t1`, `tier1`, `orchestrator` | Main strategy, debugging, and verification loop | 
| **Worker** | `t2`, `tier2`, `worker` | Bounded, noisy subtasks via `tools/worker.py` | 
| **Consultant** | `t3`, `tier3`, `consultant` | Escalation for difficult root-cause analysis (defaults to `claude_pro`) | 
| **Fallback** | `fallback` | Automatic failover if `consultant` hits rate limits or refusals | 

Reassign a tier anytime without re-entering keys:

```
uv run python3 -m tools.models set-tier worker my_qwen
uv run python3 -m tools.models set-tier consultant my_qwen   # Disables Claude CLI escalation

```

## Built-In Skills

Compact playbooks live in `freehand/skills/` and are automatically synced to `~/.freehand/skills/` on launch:

* `pwn-elf` — ELF protections, `patchelf`, GDB offset checks, PIE/leak gates, heap hygiene.

* `rev-bin` — Function-at-a-time RE (`re_ctl`), dynamic verification, Z3 timeouts.

* `web-ctf` — Step-0 soft-404 baselines, full surface coverage (cookies/headers/JS/API), raw HTTP ledger, JSON-parsed diffing, layer-ordering trap guard.

* `pcap-net` — Protocol hierarchy and conversation triage before stream extraction.

* `crypto` — Script-verified attacks with hard timeouts.

To add custom skills, drop any `<skill-name>/SKILL.md` folder into `freehand/skills/`. To also expose them natively in Claude Code (`--claude`), symlink them:

```
mkdir -p ~/.claude/skills
ln -sfn /home/dva/losa/ctf-harness/freehand/skills/* ~/.claude/skills/

```

## Tool Reference

```
# Initialize workspace & deterministic recon
python3 -m tools.init_challenge --work . [--url http://target:8000]

# Run an isolated worker subtask (auto-selects skill from state.json)
python3 -m tools.worker --work . --profile worker --stage recon --skill auto --goal "..."

# Web CTF stateful requests, soft-404 baseline, surface scan, and FP-safe diff
python3 -m tools.web_ctl --work . baseline http://target:8000
python3 -m tools.web_ctl --work . surface http://target:8000
python3 -m tools.web_ctl --work . req GET http://target:8000/api/me
python3 -m tools.web_ctl --work . diff --control-id http_1111 --test-id http_2222 --json-key flag

# Reverse engineering (auto-uses idb -> r2 -> objdump/nm)
python3 -m tools.re_ctl --work . functions ./chal --filter main
python3 -m tools.re_ctl --work . show ./chal main
python3 -m tools.re_ctl --work . strings ./chal --grep flag

# Lock a verified milestone or rewind a failed branch
python3 -m tools.verify_stage run --work . --stage poc --script scripts/poc.py --claim "..."
python3 -m tools.verify_stage rewind --work . --node N1 --reason "..."

```

## Testing

Run the full offline test suite:

```
uv run pytest -v

```
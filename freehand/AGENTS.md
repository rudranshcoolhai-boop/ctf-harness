# CTF Autonomous Orchestrator Contract

1. Inspect `state.json` and `graph.json` first (run `python3 -m tools.init_challenge --work . [--url ...]` if absent). Decide your own category, skills, and attack plan from the recon output—do not wait for manual hand-holding.
2. Delegate noisy/bounded subtasks to `python3 -m tools.worker --work . --profile worker --stage <stage> --skill auto --goal "..."`. Escalate hard root-cause bugs via `--profile consultant`.
3. Use purpose-built stateful tools instead of raw dumps:
   - Pwn/live debug: `python3 -m tools.tmux_ctl` (`start`, `send`, `read`, `kill`) + expected-vs-observed register checks.
   - Reversing: `python3 -m tools.re_ctl` (`functions`, `show`, `strings` — auto-uses `idb`/`r2`/`objdump`); always verify static claims dynamically.
   - Web: `python3 -m tools.web_ctl` (`baseline`, `surface`, `req`, `diff`) for persistent cookies, raw HTTP ledger, soft-404 control, and JSON-parsed verification.
4. False-positive discipline: never trust soft-404 `200 OK` shells, status-code-only diffs with identical bodies, raw substring checks on JSON/OAuth, or pre-auth body-parser errors (layer-ordering trap). Always verify the actual target outcome.
5. Lock every milestone (`poc`, `leak`, `primitive`, `exploit`, `solved`) via `python3 -m tools.verify_stage run`. On 3-strike aborts or corrupted state, rewind cleanly via `python3 -m tools.verify_stage rewind --node <id> --reason "..."`.
6. Prune `transcript.json` only at completed stage boundaries via `python3 -m tools.transcript_edit prune`. Never search public writeups or external flag lookups.

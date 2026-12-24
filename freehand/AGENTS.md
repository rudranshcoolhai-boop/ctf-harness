# CTF Orchestrator Contract

1. Start every challenge by checking `state.json` and `graph.json`. If absent, run `python3 -m tools.init_challenge --work .`.
2. Delegate bounded, noisy subtasks (recon slices, PCAP filtering, offset probing, gadget searches) to `python3 -m tools.worker --work . --profile worker --stage <stage> --goal "..." --skill <skill>`. Escalate hard root-cause bugs via `--profile consultant` (auto-falls back if unavailable).
3. For interactive GDB or remote sockets, use `python3 -m tools.tmux_ctl` (`start`, `send`, `read`, `kill`). Always log expected vs. observed registers/memory before changing offsets.
4. Lock every milestone (`poc`, `leak`, `primitive`, `exploit`) with `python3 -m tools.verify_stage run` so `state.json` updates and git checkpoints cleanly. Never jump to `exploit` under PIE without a verified leak.
5. If heap or workspace state gets corrupted or a worker aborts on 3 strikes, record the dead end and reset via `python3 -m tools.verify_stage rewind --node <id> --reason "..."`.
6. Prune `transcript.json` only at completed stage boundaries using `python3 -m tools.transcript_edit prune` to protect prompt caching and tool-call pairing. Never keep critical facts only in transcript.
7. Never search the public web for CTF writeups or external flag lookups.

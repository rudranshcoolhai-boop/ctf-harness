---
name: rev-bin
description: Reverse engineering workflow for stripped, obfuscated, or multi-function binaries
---
# Reverse Engineering Playbook

1. Never dump full binary disassembly or full decompilation into context. Query one function, xref, or string slice at a time (`idb`, headless Ghidra, or `r2 -q -c`).
2. Cross-check static decompiler claims dynamically in `gdb` (`tmux_ctl.py`) or `ltrace`/`strace`—especially when packing, anti-debug, or runtime decryption is suspected.
3. Track cross-function data flow explicitly in `graph.json` (`open` -> `verified` or `rejected`) and test falsifying inputs before committing to a complex solver.
4. Always wrap `z3` or `angr` scripts with a hard 30s timeout and validate the recovered input directly against the real binary.

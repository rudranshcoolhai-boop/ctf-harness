---
name: crypto
description: Cryptanalysis workflow enforcing scripted verification
---
# Crypto Playbook

1. Never compute modular inverses, hex XORs, polynomial math, or lattice reductions in prose—write and execute a Python (`pycryptodome` / `z3` / Sage) script for every step.
2. Test attack scripts on a tiny synthetic instance with a known key first before running on the challenge parameters.
3. Enforce hard timeouts (30–60s) on brute-force or solver scripts so the agent cannot hang.

---
name: pwn-elf
description: Binary exploitation workflow for Linux ELF binaries (stack, ROP, PIE, heap, glibc)
---
# Pwn ELF Playbook

1. Read `artifacts/recon_elf.log` and `state.json` first; verify target `libc` and `ld.so` are indexed. If bundled libs exist, patch a local copy via `patchelf` so local offsets match remote.
2. Never trust static stack-frame guesses: measure exact return-address or overwrite offsets dynamically inside `tmux_ctl.py` + `gdb` (check epilogue stack-pointer restoration paths).
3. Enforce stages via `verify_stage.py`:
   - `poc`: reproducible crash or bug trigger.
   - `leak`: verify PIE/libc base ends in `0x000` (`--check-page-aligned-hex`) under ASLR.
   - `primitive`: verify arbitrary read/write or controlled RIP.
   - `exploit`: obtain shell or read real target flag with mitigations intact.
4. On heap UAF/corrupted tcache, never blindly retry payloads on broken state—diagnose free-list corruption and rewind to `last_good_commit`.

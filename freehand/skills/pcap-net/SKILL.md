---
name: pcap-net
description: Network traffic and PCAP triage without flooding context
---
# PCAP Analysis Playbook

1. Never convert a full PCAP to plain text. Start from `artifacts/recon_pcap.log` (`tshark -q -z io,phs` and `conv,tcp`).
2. Inspect targeted streams (`tshark -q -z follow,tcp,ascii,<id>`) or write a small Python/`tshark -T fields` filter script inside `worker.py` so outputs stay tiny.
3. Record confirmed credentials, endpoints, and extracted file hashes in `state.json` with exact stream/frame references.

---
name: web-ctf
description: Web CTF and AppSec methodology enforcing soft-404 baselines, full surface coverage, persistent sessions, and strict false-positive discipline
---
# Web CTF Playbook (TeamH4C #74 + Battle-Tested FP Guards)

1. **Step-0 Soft-404 Baseline:** Run `python3 -m tools.web_ctl baseline <url>` first so SPA/CDN 200-OK shells are automatically flagged (`matches_soft404=true`) and never mistaken for real routes.
2. **Full Attack Surface (Not Just Forms):** Run `python3 -m tools.web_ctl surface <url>`, then explicitly check **cookies, custom headers, HTTP methods, JS bundles, and JSON/GraphQL bodies**—agents miss bugs when they only fuzz visible URL params and login forms.
3. **Persistent State & Raw Ledger:** Send multi-step requests through `python3 -m tools.web_ctl req` so cookies and redirects persist across turns and raw evidence stays in `artifacts/http_ledger.jsonl` (never rely on lossy summaries).
4. **False-Positive Discipline:**
   - Verify claims with `python3 -m tools.web_ctl diff --control-id ... --test-id ... [--json-key ...]`.
   - Always JSON-parse responses—never substring-match keys like `access_token` inside error/claims JSON.
   - Beware the **Layer-Ordering Trap**: a 400 validation error does not prove you bypassed auth (a parser can run ahead of auth middleware)—re-test with a valid minimal body.
   - Follow every redirect and confirm real target data/flag, not just a `2xx` or delivered POST.

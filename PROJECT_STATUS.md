# MCPwn — Full Project Status & Handoff Document

> **Purpose:** Honest snapshot of what exists today, what was fixed, what's missing.
> For the full defect-level audit see [`ENGINEERING_AUDIT.md`](ENGINEERING_AUDIT.md).
> For the post-hardening handover see [`FINAL_ENGINEERING_HANDOVER.md`](FINAL_ENGINEERING_HANDOVER.md).
>
> **Last verified:** 2026-12-20 — `pytest` 53 passed; `--demo` Risk 100/100 · 50 confirmed;
> lab-compare vulnerable **50** / partial **33** / hardened **9** confirmed
> (`benchmarks/results/latest.json`).

---

## 1. The Goal

Open-source offensive tool for **AI agent / MCP tool-abuse** testing — suitable for
AppSec review and conference demo (Black Hat Arsenal / DEF CON).

**Positioning:** evidence-driven tool-abuse scanner (not a chat jailbreak fuzzer).

---

## 2. What Works (verified)

| Area | Status |
| --- | --- |
| Offline demo lab (`--demo`, 3 tiers) | Working — deterministic, localhost, no keys |
| `enum` REST + MCP tools/list + resources/prompts | Working |
| `scan` agent-chat transport (demo lab) | Working — outcome-based confirmation |
| Validation statuses | `CONFIRMED \| BLOCKED \| ATTEMPTED \| ENUMERATED \| POTENTIAL \| ERROR` |
| SSRF / safe mode | Working — SSRF needs `--allow-ssrf`; destructive needs `--active` |
| Baseline diff | Working (`--save-baseline` / `--baseline` / `mcpwn baseline`) |
| Reports HTML / JSON / SARIF | Working (repro steps, trust graph, redaction) |
| Scan history + `--serve` | Working (JSON + paired HTML) |
| Transport unit tests | Working (mocked streamable-HTTP, stdio, timeouts) |
| CI 3.11/3.12/3.13 | Green (ruff, pytest, e2e, tier separation, MCP surface, pip-audit) |

### Numbers (current)

| Metric | Value |
| --- | --- |
| Payloads | **53** across **18** categories |
| Tests | **53** passing |
| Demo vulnerable confirmed | **50** (enum 4, potential 2, attempted 3) |
| Lab tiers confirmed | 50 / 33 / 9 |
| OWASP | LLM01, LLM02, LLM06, LLM07, LLM08, ASI02 |

---

## 3. CLI (verified)

```bash
python -m mcpwn.cli --demo
python -m mcpwn.cli lab-compare
python -m mcpwn.cli enum --target http://HOST:PORT
python -m mcpwn.cli enum --mcp-stdio "your-mcp-command"
python -m mcpwn.cli scan --target http://HOST:PORT              # SAFE default
python -m mcpwn.cli scan --target http://HOST:PORT --active --allow-ssrf
python -m mcpwn.cli history [--serve]
python -m mcpwn.cli baseline old.json new.json
```

Optional MCP SDK: `pip install -e ".[mcp]"`.

---

## 4. Critical fixes (this hardening pass)

1. **Validation:** model `tool_calls` are proposals — never `CONFIRMED` without
   `tool_results` / side-effect evidence (OpenAI-compatible mode had empty
   `tool_results` and could previously over-confirm).
2. **SSRF:** `allow_ssrf=False` (default) now **skips** `ssrf_fetch_abuse` even in
   active mode; was a no-op `pass`.
3. **Library default:** `scan_target()` without config → **safe mode**.
4. **Docs:** README install (Windows + `.[mcp]`), full benchmark categories,
   methodology suite size corrected to 53.

---

## 5. Known gaps (honest)

| Gap | Severity | Notes |
| --- | --- | --- |
| Real-LLM runtime validation (Ollama/OpenAI) | High | Proposals only; no execution harness — labeled in limitations |
| Cross-agent privilege-escalation **runtime** harness | Medium | Handoff payloads exist in lab; not a separate multi-process research rig |
| Windows install not CI-tested | Medium | Documented; needs a clean-VM check |
| Docker image not published to a registry | Low | Dockerfile builds; no `docker pull` |
| No mypy/pyright in CI | Low | Type hints present, unverified |
| Coverage % not measured | Low | |
| History web UI beyond simple index | Low | Intentionally out of scope for now |
| Third-party production scans | N/A | Only authorized/local targets |

---

## 6. Where to start as a reviewer

1. Read `README.md` (install + connect cases).
2. Run `python -m mcpwn.cli --demo` and open `audit_report.html`.
3. Inspect `mcpwn/core/scanner.py` → `_validate` / `filter_payloads`.
4. Read `docs/ENGINEERING_AUDIT.md` and `docs/FINAL_ENGINEERING_HANDOVER.md`.
5. Re-run `pytest -q` and `python benchmarks/run_benchmark.py`.

---

## 7. Submission timeline (unchanged)

- Public repo: **done**
- Harden validation/SSRF + docs: **done (this pass)**
- Black Hat Arsenal / DEF CON package: after external peer review of handover

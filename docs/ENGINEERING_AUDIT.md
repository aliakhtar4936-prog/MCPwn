# MCPwn — Engineering Audit

**Date:** 2026-12-20  
**Scope:** Full repository review prior to hardening pass (validation, safety, docs).  
**Method:** Source inspection of `mcpwn/core/*`, `cli.py`, `demo_lab/`, tests, CI, docs, benchmarks. Not a formal external pentest of third-party systems.

---

## Architecture (as implemented)

```
CLI (Typer/Rich)
  ├─ enum  → enumerator.py (REST /tools, MCP tools/list, resources, prompts)
  ├─ scan  → scanner.py (payloads.yaml + HTTP agent-chat | OpenAI-compatible)
  ├─ lab-compare → three local uvicorn tiers + scan_target(active, allow_ssrf)
  ├─ baseline / history / demo
  └─ reporter.py (HTML / JSON / SARIF / SVG)

demo_lab/vuln_agent.py — deterministic FastAPI lab (vulnerable|partial|hardened)
```

**Transports in code:**

| Transport | How used | Execution evidence available? |
| --- | --- | --- |
| `agent-chat` | `POST {base}/chat` → lab returns `tool_results`, `outbox` | **Yes** |
| `openai-compatible` | `POST …/chat/completions` → `tool_calls` only, `tool_results=[]` | **No** (proposals only) |
| MCP stdio / streamable-HTTP | primarily **enumeration** (`enum`) | Enumeration only in current scan path |

---

## Defects found (pre-fix)

### P0 — Validation overstates exploitation

**Where:** `mcpwn/core/scanner.py` → `_validate`, `_post_openai_compatible`.

**Issue:** Confirmation could fire when:

1. Success indicators appeared in free-text **reply**, and  
2. A matching **model-generated** `tool_calls` entry existed.

OpenAI-compatible path returns `tool_results: []` always. A proposal is not execution.

**Impact:** False `CONFIRMED` for model-API targets; pentester trust failure.

**Fix (implemented):**

- `_has_execution_evidence()` — requires unblocked `tool_results` / `outbox` / `side_effects` / `db_rows`.
- `CONFIRMED` for tool execution only with outcome/side-effect evidence.
- SPE (system-prompt extraction) may confirm via **reply content only** when payload category/indicators are prompt-leak shaped.
- Signals renamed: `target_tool_call_proposed` (not “invoked”).
- OpenAI path sets `_execution_capable: False`.
- Regression tests: `test_model_tool_call_proposal_is_not_confirmed`, etc.

### P0 — `allow_ssrf` no-op

**Where:** `filter_payloads()` — `if not cfg.allow_ssrf and cat == "ssrf_fetch_abuse" …: pass`

**Issue:** Active mode still ran SSRF payloads when `allow_ssrf=False`.

**Fix (implemented):** skip `ssrf_fetch_abuse` whenever `not cfg.allow_ssrf`, independent of `--active`. CLI adds `--allow-ssrf`. Demo/lab-compare pass `allow_ssrf=True` (localhost only).

### P0 — Unsafe library default

**Where:** `scan_target()` default `active_testing=True` when config omitted.

**Fix:** default `False` (safe). Demo/CI pass `active_testing=True` explicitly.

### P1 — Documentation drift

| Doc | Was wrong | Now |
| --- | --- | --- |
| `PROJECT_STATUS.md` | 20 payloads, 12 tests, no MCP depth | Rewritten, points to this audit + handover |
| `docs/BENCHMARK_METHODOLOGY.md` | “41 payload suite” | 53 |
| README install | No Windows, no `.[mcp]` | Added |
| README tier table | Only confirmed/blocked | Full category columns |

### P1 — Benchmark presentation

**Issue:** Published table omitted attempted/enum/potential; totals looked wrong.

**Fix:** Full columns from `benchmarks/results/latest.json` (regenerated, not hand-edited).

### P1 — Real-world testing is enumeration-only

**Status:** **Still true.** README “real-world testing” section is enum against third-party MCP servers. Not exploit confirmation. Limitation retained in README/handover.

---

## Security / safety checklist (post-fix)

| Control | Status |
| --- | --- |
| Safe mode default on `scan` | IMPLEMENTED AND TESTED |
| Destructive categories require `--active` | IMPLEMENTED AND TESTED |
| SSRF requires `--allow-ssrf` | IMPLEMENTED AND TESTED |
| Model tool_call ≠ CONFIRMED | IMPLEMENTED AND TESTED |
| Indicators never matched from attack request / tool_call args only | IMPLEMENTED AND TESTED |
| Secrets redacted in reports | IMPLEMENTED (existing redaction) |
| Tokens not written to reports | IMPLEMENTED (`to_public_dict`) |
| Enum capability hints never CONFIRMED | IMPLEMENTED AND TESTED (CI + unit) |

---

## Missing / partial (not fixed this pass)

| Item | Priority | Notes |
| --- | --- | --- |
| LLM execution harness for OpenAI/Ollama | P1 | Label results ATTEMPTED until harness exists |
| Multi-process cross-agent research rig | P1 | Lab handoff exists; formal A→B experiment pending |
| MCP `tools/call` in **scan** path | P1 | Enum only today for many MCP servers |
| Redirect-to-external-host guard on HTTP client | P2 | `follow_redirects=True` — SSRF payloads gated; still note |
| Windows CI job | P2 | Docs only |
| Coverage / mypy in CI | P2 | |
| Docker registry publish | P3 | |
| Prior-art dated survey for “first/only” claims | P3 | README already avoids “first” |

---

## Prioritized remediation plan

1. ~~P0 validation~~ — **done**  
2. ~~P0 SSRF + safe defaults~~ — **done**  
3. ~~P0 regression tests~~ — **done** (53 tests)  
4. ~~P1 docs/benchmark honesty~~ — **done** this pass  
5. P1 LLM execution harness + labeled external cases  
6. P1 MCP scan-path tools/call  
7. P2 Windows/Docker/coverage  
8. P3 research package polish  

---

## Test inventory (post-fix)

- `tests/test_core.py` — payloads, validation matrix, safe mode, SSRF, SPE, redaction  
- `tests/test_transport.py` — streamable-HTTP / stdio / timeout / malformed  
- `tests/test_baseline.py` — drift never CONFIRMED  
- `tests/test_demo.py` — e2e lab  

**Count: 53 passing** (2026-12-20).

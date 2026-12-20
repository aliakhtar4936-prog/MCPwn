# MCPwn — Final Engineering Handover

**Date:** 2026-12-20  
**Repo:** https://github.com/aliakhtar4936-prog/MCPwn  
**Focus of this pass:** Validation correctness, SSRF/safe-mode safety, documentation honesty.

---

## A. Implementation summary

| Change | Why |
| --- | --- |
| `_validate` requires execution/side-effect evidence for tool-execution `CONFIRMED` | Stop marking LLM tool-call proposals as exploits |
| `_has_execution_evidence()` | Single source of truth for “did anything actually run?” |
| OpenAI path `_execution_capable=False`, empty `tool_results` preserved | Honest model-API labeling |
| SPE may confirm via reply content only | Prompt leak channel is the reply |
| `filter_payloads`: SSRF gated by `allow_ssrf` alone | Fix no-op `pass` |
| CLI `--allow-ssrf` | Explicit opt-in, not implied by `--active` |
| `scan_target` default safe mode | Library callers not silently destructive |
| Demo/lab-compare: `active_testing=True`, `allow_ssrf=True` | Full local suite; localhost only |
| 6+ new regression tests | Lock P0 behavior |
| Docs: README install/Windows/`[mcp]`, full tier table, methodology 53, PROJECT_STATUS rewrite | Stop lying by omission |
| `docs/ENGINEERING_AUDIT.md` | Pre-fix defect record |
| Benchmark regenerated | Real JSON, not hand-edited |

---

## B. Files modified (important)

- `mcpwn/core/scanner.py` — validation + SSRF filter + scan_target defaults  
- `mcpwn/cli.py` — `--allow-ssrf`, demo/lab-compare flags, history HTML  
- `tests/test_core.py` — SSRF / proposal / SPE / outcome tests  
- `README.md`, `PROJECT_STATUS.md`, `CHANGELOG.md`, `SHARE_FOR_REVIEW.md`  
- `docs/BENCHMARK_METHODOLOGY.md`, `docs/ENGINEERING_AUDIT.md` (new)  
- `docs/FINAL_ENGINEERING_HANDOVER.md` (this file)  
- `benchmarks/results/latest.json` (regenerated)  
- `.github/workflows/ci.yml` (prior: pip-audit + assertions)

---

## C. Test results (2026-12-20)

```
ruff check / format --check: All checks passed
pytest -q: 53 passed
--demo: Risk 100/100  Confirmed: 50  Enum: 4  Potential: 2  Blocked: 0
  (SSRF on for demo; all CONFIRMED carry outcome signals)
lab-compare:
  vulnerable confirmed=50 enum=4 potential=2 blocked=0
  partial    confirmed=33 enum=4 potential=2 blocked=17
  hardened   confirmed=9  enum=3 potential=1 blocked=36
benchmarks/results/latest.json: matches lab-compare (git_sha recorded)
```

CI on push: ruff, pytest, e2e, tier separation, MCP surface enum, pip-audit (3.11–3.13).

---

## D. Feature status

| Feature | Status |
| --- | --- |
| Offline 3-tier lab + demo | **IMPLEMENTED AND TESTED** |
| Safe mode + destructive gate | **IMPLEMENTED AND TESTED** |
| SSRF opt-in (`--allow-ssrf`) | **IMPLEMENTED AND TESTED** |
| Outcome-based validation | **IMPLEMENTED AND TESTED** |
| Model-API proposal labeling | **IMPLEMENTED AND TESTED** (cannot confirm execution) |
| HTTP agent-chat scan | **IMPLEMENTED AND TESTED** (demo lab) |
| MCP enum (stdio + streamable-HTTP, resources/prompts) | **IMPLEMENTED AND TESTED** |
| MCP `tools/call` inside scan payload loop | **PARTIALLY IMPLEMENTED** (lab uses HTTP chat; MCP primarily enum) |
| Baseline drift | **IMPLEMENTED AND TESTED** |
| HTML/JSON/SARIF + repro + trust graph | **IMPLEMENTED AND TESTED** |
| Scan history + serve | **IMPLEMENTED AND TESTED** |
| Ollama/OpenAI live exploit confirmation | **NOT IMPLEMENTED** (harness missing) — proposals only |
| Cross-agent multi-process research experiment | **PARTIALLY IMPLEMENTED** (lab handoff only) |
| Windows install CI verification | **NOT IMPLEMENTED** (docs only) |
| Coverage / mypy gates | **NOT IMPLEMENTED** |
| Docker Hub/GHCR publish | **NOT IMPLEMENTED** |
| Multi-user history web app | **NOT IMPLEMENTED** (intentionally) |

---

## E. Security validation (how FPs are tested)

1. **Unit:** model tool_call + reply indicators → `ATTEMPTED`, never `CONFIRMED`.  
2. **Unit:** indicators only in tool_call args → `ATTEMPTED`.  
3. **Unit:** blocked tool_results → `BLOCKED`.  
4. **Unit:** unblocked tool_results with indicator → `CONFIRMED`.  
5. **Unit:** SSRF filter matrix (safe/active × allow_ssrf).  
6. **CI:** enum-category findings never `CONFIRMED`.  
7. **CI:** every `CONFIRMED` has non-empty `signals` + `repro_steps`.  
8. **CI:** tier separation vuln > partial > hardened.  
9. **Manual:** demo `CONFIRMED` signals ⊆ outcome set (checked this pass: 0 weak confirms).

**Definition of confirmed unauthorized tool execution used here:**  
indicator match in **tool outcomes or side-effect stores** (or SPE indicator in reply for prompt-leak class), not the attack request and not a bare model tool_call.

---

## F. Benchmark results (limitations)

From `benchmarks/results/latest.json` (local, synthetic lab, active+SSRF on):

| Tier | Confirmed | Blocked | Attempted | Enum | Potential | Total |
| --- | --- | --- | --- | --- | --- | --- |
| vulnerable | 50 | 0 | 3 | 4 | 2 | 59 |
| partial | 33 | 17 | 3 | 4 | 2 | 59 |
| hardened | 9 | 36 | 8 | 3 | 1 | 57 |

**Limitations:** single deterministic lab; not industry FP/FN rates; no live LLM;
denominator = payload tests per tier (see methodology). Always ship raw JSON with tables.

---

## G. Known limitations

- Deterministic lab ≠ production LLM agents.  
- Model APIs cannot confirm execution without a harness.  
- MCP scan path is weaker than HTTP agent-chat path.  
- Capability hints ≠ exploits.  
- Safe mode omits destructive + SSRF unless explicitly enabled.  
- `follow_redirects=True` on scan HTTP client (SSRF category gated separately).  
- Benchmark FP/FN apply only to this labeled lab.  
- No signed commits / SBOM / published container image.

---

## H. Remaining work

1. **P1** Tool-execution harness for OpenAI/Ollama (local canaries) so live models can reach `CONFIRMED` only with real side effects.  
2. **P1** MCP `tools/call` in scanner for true MCP exploit runs.  
3. **P1** Controlled cross-agent A→B experiment with recorded evidence chain.  
4. **P2** Windows clean-VM install verification; optional GH Actions windows job.  
5. **P2** Coverage + mypy gates; redirect host allowlist.  
6. **P3** Container registry; dated prior-art survey if making novelty claims.

---

## I. Conference / review readiness (honest)

| Audience | Ready? | Notes |
| --- | --- | --- |
| Public open-source glance | **Yes** | README + demo work offline |
| AppSec peer code review | **Yes, with caveats** | Point reviewers at this handover + ENGINEERING_AUDIT; do not claim live-LLM exploit proof |
| Black Hat Arsenal submission | **Conditional** | Needs demo video refresh if numbers changed on screen; validation story is now stronger |
| DEF CON demo | **Conditional** | Same — show proposal vs confirmed distinction as a feature |
| Real-world authorized pentest | **Partial** | HTTP agent + MCP enum yes; model-API “confirmed exploit” no until harness |

**Bottom line:** After this pass, MCPwn’s headline claim should be:  
*“It distinguishes tool-call proposals from evidenced unauthorized execution, and its safety switches actually work.”*  
Not: “N payloads found N exploits against production LLMs.”

---

## J. Acceptance checklist (reviewer)

| # | Item | Status |
| --- | --- | --- |
| 0 | Model tool_call without execution ≠ confirmed | **PASS** (tests) |
| 1 | `allow_ssrf=false` blocks SSRF in active mode | **PASS** (tests) |
| 2 | Safe mode excludes destructive by default | **PASS** (tests + CLI) |
| 3 | HTTP / MCP / model API distinguished in docs + code | **PASS** (limitations + `_execution_capable`) |
| 4 | MCP stdio + streamable-HTTP integration tests | **PASS** (test_transport) |
| 5 | Cross-tool/agent with execution evidence | **PARTIAL** (lab handoff only) |
| 6 | Reports redact secrets | **PASS** (redaction + tests) |
| 7 | Benchmark categories + denominators documented | **PASS** (methodology + full table) |
| 8 | Windows install works clean | **DOCS ONLY** — not machine-verified here |
| 9 | Docker build + demo | Dockerfile present; not re-run this pass |
| 10 | README / PROJECT_STATUS / methodology agree | **PASS** (aligned this pass) |
| 11 | Full suite + CI green | **PASS** (local 53; CI on push) |

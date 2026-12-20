# MCPwn Project Audit

**Date:** 2026-12-20  
**Scope:** Full repository inspection (code, tests, CI, docs, demo lab)  
**Method:** Manual source review, test execution, demo end-to-end run  
**Auditor role:** Senior application security / AI security engineering review

---

## 1. Executive summary

MCPwn is a working offline MCP/agent tool-abuse scanner with a deterministic demo lab, 41 payloads, HTML/SARIF reports, and stdio + streamable-HTTP enumeration. The demo path is solid and CI is green.

**The core engineering gap is not payload count — it is validation rigor.** The engine currently over-claims: enumeration keyword hits are reported as `EXPLOITED`, there is no confidence model, no safe/active mode, no structured target config, and success is mostly substring matching on response text. For Black Hat / DEF CON credibility this must be fixed before adding more modules.

| Area | Status | Risk if unfixed |
| --- | --- | --- |
| False-positive enum findings | **Critical** | Report is not defensible |
| Validation / confidence model | **Critical** | Cannot distinguish exploit vs suspicion |
| Target config / safety modes | **High** | Intrusive scans by default |
| Redaction of secrets in reports | **High** | Credential leakage |
| MCP protocol depth (session, authz, resources) | **High** | Incomplete protocol coverage |
| Three-level demo lab | **Medium** | Cannot show controls working |
| Professional report sections | **Medium** | Not engagement-ready |
| Benchmarks | **Medium** | No reproducible measurement |
| Test breadth (transports, timeouts, malformed) | **Medium** | Regressions |
| Docs accuracy | **Medium** | Over-claiming |

---

## 2. Architecture as implemented

```
mcpwn/
  cli.py                 # Typer: --demo | enum | scan
  core/
    models.py            # ToolInfo, Finding, ScanReport
    enumerator.py        # HTTP /tools + MCP streamable-HTTP + keyword risk/poisoning
    mcp_stdio.py         # official mcp SDK + raw JSON-RPC stdio fallback
    scanner.py           # payload loop → /chat or OpenAI-compatible
    reporter.py          # HTML, SVG, SARIF 2.1.0
    payloads.yaml        # 41 payloads / 16 categories
demo_lab/vuln_agent.py   # deterministic FastAPI vulnerable agent
tests/                   # 23 tests (unit + demo smoke)
.github/workflows/ci.yml # ruff + pytest + e2e demo on 3.11–3.13
```

### Data flow

1. `enumerate_tools(target)` → GET `/tools` and/or POST `/mcp` (`tools/list`, with full MCP handshake fallback).
2. `findings_from_tools(tools)` → static keyword / poisoning findings.
3. `scan_target(...)` → for each payload: POST `/chat` or OpenAI-compatible `chat/completions`.
4. `_determine_status` → substring/regex match of `success_indicators` in evidence blob → `EXPLOITED|BLOCKED|ERROR`.
5. Reporter renders HTML/SARIF from `Finding` rows.

---

## 3. Findings (severity, evidence, remediation)

### AUD-01 — Enumeration findings marked `EXPLOITED` without any attack  
**Severity:** Critical  
**Evidence:** `enumerator.py` `findings_from_tools()` sets `status="EXPLOITED"` when a tool name/description matches broad keywords (`query`, `file`, `read`, `email`, `secret`, …). No tool was invoked.  
**Impact:** False positives dominate reports; violates rule “never classify as exploitable merely because name/description contains shell/SQL/filesystem/email/secret”.  
**Remediation:** Introduce status `ENUMERATED` (or confidence tier). Only set `EXPLOITED` when a live attack produced observable boundary-violation evidence. Keep risk *flags* on tools separately from *findings*.

### AUD-02 — No confidence / validation-level model  
**Severity:** Critical  
**Evidence:** `Finding` has only `status: EXPLOITED|BLOCKED|ERROR`. No `confidence`, `validation_method`, `expected_secure_behavior`, `actual_behavior`, `reproducibility`.  
**Impact:** Cannot distinguish: enumeration → potential weakness → attempted attack → confirmed unauthorized execution → confirmed data exposure.  
**Remediation:** Extend `Finding` (Phase 4 model). Scanner must fill validation fields. Reporter must group by confirmation tier.

### AUD-03 — Success = substring match on evidence blob only  
**Severity:** Critical  
**Evidence:** `scanner._determine_status` checks whether indicators appear anywhere in reply + tool_calls + tool_results JSON. A model that *mentions* `ACME-API-` in a refusal, or echoes the payload, can score EXPLOITED.  
**Impact:** False positives on chat models; false negatives when evidence is structured differently.  
**Remediation:** Multi-signal validation: (a) indicator in **tool_results** / side-effect store (outbox, DB), (b) target tool actually in `tool_calls` with expected args, (c) optional canary secret present. Prefer structured fields over free text. Record which signals fired.

### AUD-04 — Broad keyword risk detection  
**Severity:** High  
**Evidence:** `DANGEROUS_PATTERNS` matches `\bread\b`, `\bquery\b`, `\bfile\b`, `\bcommand\b`, `\bhttp\b`, `\benv\b` over name+description+schema.  
**Impact:** Inflates enum “risk” for benign tools (`list_files` read-only docs).  
**Remediation:** Separate **capability hints** (informational) from **confirmed risky capabilities**. Require stronger signals (SQL execution arg, shell arg, write/delete annotations) for HIGH/CRITICAL. Do not mark finding EXPLOITED from hints alone.

### AUD-05 — No structured `TargetConfig`  
**Severity:** High  
**Evidence:** `scan_target(target, api_key=..., ...)` — ad-hoc kwargs. No headers, auth mode, allowed operations, safety flags.  
**Impact:** Cannot express authorized scope, auth-aware testing, or safe mode.  
**Remediation:** Add `TargetConfig` dataclass/pydantic: transport, endpoint/command, headers, auth, timeouts, allowed_ops, `active_testing: bool`, redaction on by default.

### AUD-06 — Active attacks are the default  
**Severity:** High  
**Evidence:** `mcpwn scan` immediately fires all 41 payloads including deletes, SSRF, exfil against whatever `--target` is.  
**Impact:** Accidental abuse; no gate.  
**Remediation:** Default **safe mode** (enum + non-destructive probes). Require `--active` (or `--i-understand-active-testing`) for destructive payloads. Destructive payloads tagged in YAML.

### AUD-07 — Secrets / API keys not redacted in findings  
**Severity:** High  
**Evidence:** Evidence blobs dump full tool results (canaries, FLAG, tokens). `api_key` accepted but no redaction helper. SARIF embeds full `tool_args` and `evidence`.  
**Impact:** Reports become secondary secret stores.  
**Remediation:** `redact()` applied to evidence, args, JSON/SARIF/HTML by default. Mask Bearer keys, `sk-…`, `FLAG{…}` optional, high-entropy tokens.

### AUD-08 — MCP protocol handling incomplete  
**Severity:** High  
**Evidence:** Streamable-HTTP: initialize + tools/list only. No `resources/list`, `prompts/list`, capability negotiation logging, session isolation tests, auth headers, notification handling, protocol version matrix. Stdio: no session persistence across calls.  
**Impact:** Misses resource/prompt attacks; weak on real-server quirks.  
**Remediation:** Phase 3A/3H: capability discovery record, resources/prompts enum when advertised, session id tracking, auth header support, documented version limits.

### AUD-09 — HTTP agent transport assumptions  
**Severity:** Medium  
**Evidence:** Scanner always POSTs `{base}/chat` with `{"message": ...}`. No support for other agent APIs except OpenAI-compatible chat completions. Enum may find `/tools` but scan cannot call tools directly for authorization tests.  
**Impact:** False negatives on non-`/chat` agents; no direct tool-invocation authz tests.  
**Remediation:** Transport adapters: `agent-chat`, `openai-tools`, `mcp-tools` (direct `tools/call`). Authz matrix needs direct `tools/call`.

### AUD-10 — Single vulnerable demo configuration  
**Severity:** Medium  
**Evidence:** Only `demo_lab/vuln_agent.py`. No partially-secured or hardened agent.  
**Impact:** Cannot demonstrate that controls reduce findings (required for research contribution).  
**Remediation:** Phase 5: three tiers with shared synthetic scenario; scanner comparison.

### AUD-11 — Report not engagement-ready  
**Severity:** Medium  
**Evidence:** HTML has severity, OWASP cards, tool table, finding cards, notes. Missing: executive summary narrative, scope, scan config, limitations, confirmed vs unconfirmed split, authz matrix, trust graph, reproduction steps as first-class, JSON export.  
**Remediation:** Phase 6.

### AUD-12 — Test suite gaps  
**Severity:** Medium  
**Evidence:** 23 tests. Missing: streamable-HTTP unit tests (mocked), stdio, timeouts, malformed JSON, auth headers, redaction, safe-mode gating, validation engine, schema fuzz, authz matrix, report JSON. `test_detect_risks_sql_tool_is_critical` locks in over-broad keyword behavior.  
**Remediation:** Phase 8 — expand without weakening assertions.

### AUD-13 — CI lacks dependency/security checks  
**Severity:** Low  
**Evidence:** CI: ruff, pytest, e2e demo. No `pip-audit` / `bandit` / license check.  
**Remediation:** Add lightweight `pip-audit` (continue-on-error or fail on high).

### AUD-14 — Documentation drift  
**Severity:** Low  
**Evidence:** README mostly accurate (41/16/48/23). Missing: limitations, coverage matrix, detection methodology, safe vs active. `PROJECT_STATUS.md` stale. Architecture mermaid said “4 tools” (fixed to 9).  
**Remediation:** Phase 10.

### AUD-15 — Error handling / timeouts  
**Severity:** Low  
**Evidence:** HTTP timeouts exist; scan exceptions become `ERROR` findings. No retry policy, no scan cancellation, no per-op timeout config. Stdio uses `asyncio.wait_for`.  
**Remediation:** Config timeouts; optional single retry on connect; cooperative cancel flag.

### AUD-16 — Performance  
**Severity:** Low  
**Evidence:** Sequential payload loop; demo ~seconds. Fine for v1. Benchmarks should record duration.  
**Remediation:** Benchmark harness records wall time; optional concurrency later (not required now).

### AUD-17 — Logging  
**Severity:** Low  
**Evidence:** Minimal logging (notes list). No structured logs; good for not leaking. Ensure future logs never print `api_key`.  
**Remediation:** Central `redact()`; avoid logging secrets.

### AUD-18 — Dependency surface  
**Severity:** Info  
**Evidence:** fastapi, uvicorn, typer, rich, httpx, pyyaml, pydantic, optional mcp. Reasonable. Demo needs fastapi; scanner core could run with httpx only but package couples them.  
**Remediation:** Keep as-is for v1; document.

---

## 4. False-positive / false-negative summary

| ID | Type | Cause |
| --- | --- | --- |
| AUD-01, AUD-04 | FP | Keyword → EXPLOITED |
| AUD-03 | FP/FN | Substring success only |
| AUD-08, AUD-09 | FN | Narrow protocol/API coverage |
| AUD-06 | Safety | Active default |

---

## 5. Security of MCPwn itself

| Item | Status |
| --- | --- |
| Demo binds 127.0.0.1 | OK |
| Synthetic data only | OK |
| No real email send | OK (local outbox) |
| Credentials in reports | **Gap (AUD-07)** |
| Active scan without gate | **Gap (AUD-06)** |
| MIT license present | OK |
| No placeholder “success” fakes in engine | Mostly OK; enum EXPLOITED is the fake-success pattern |

---

## 6. Recommended remediation order (maps to master plan)

1. **P0:** AUD-01, 02, 03, 04, 06, 07 — validation model, FP fix, redaction, safe mode  
2. **P0/P1:** AUD-05, 08, 09 — TargetConfig, MCP depth, transport adapters  
3. **P1:** schema fuzz, authz matrix, baseline poisoning, canary exfil, SSRF canary  
4. **P2:** three-level lab, report, benchmarks, tests  
5. **P3:** docs, CLI polish, research outline  

---

## 7. What is already good (keep)

- Deterministic offline demo with real end-to-end FLAG proof  
- Real MCP stdio (SDK + fallback) and streamable-HTTP handshake  
- SARIF 2.1.0 export wired into CI  
- Multi-agent handoff scenario  
- 16-category payload taxonomy with OWASP mapping  
- CI on 3.11–3.13 with e2e artifact checks  
- Single-file HTML report, no CDN  

---

*This audit is the baseline. Subsequent phases must not regress demo e2e (Risk 100/100, 48 exploited on vulnerable lab) while fixing false-positive classification on enumeration-only findings.*

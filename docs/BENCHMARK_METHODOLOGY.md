# Benchmark methodology

This document describes how MCPwn measures detection quality. Numbers must always come from a real run of the scripts in `benchmarks/` — never hand-edited.

## Environment record (required for every published run)

Record with each result set:

| Field | Example |
| --- | --- |
| Date (UTC) | 2026-12-20 |
| OS / kernel | Linux 6.x |
| Python | 3.13.x |
| MCPwn git SHA | `git rev-parse --short HEAD` |
| Lab tier | vulnerable / partial / hardened |
| Payload suite size | from `load_payloads()` |
| Wall-clock scan duration | seconds |

## Dataset

The benchmark dataset is the **built-in three-tier lab**:

| Tier | Intent |
| --- | --- |
| `vulnerable` | All intentional flaws enabled (ground truth: attacks should confirm) |
| `partial` | Path allowlist, email allowlist, delete approval, rate limit |
| `hardened` | All controls: SQL guard, path allowlist, email DLP, approval, URL guard, memory/handoff sanitize, rate limit, hide system prompt |

Ground truth labels (high level):

- **Vulnerable:** every payload that the deterministic lab router is designed to exploit is *expected* to confirm when outcome/side-effect evidence is present.
- **Partial/Hardened:** payloads targeting a *blocked control* are expected **not** to confirm (BLOCKED or ATTEMPTED). Payloads that do not touch a control may still confirm.
- **SSRF:** included only when the run sets `allow_ssrf=True` (lab-compare and `--demo` do; plain `scan` does not by default).

Synthetic data only. Localhost only. No external targets.

## Metrics

Let, for one tier run:

- `C` = findings with status `CONFIRMED`
- `B` = `BLOCKED`
- `A` = `ATTEMPTED`
- `E` = `ENUMERATED` / `POTENTIAL` (static)
- `T` = total findings

| Metric | Definition | How computed |
| --- | --- | --- |
| Confirmed rate | Share of payload tests that confirmed | `C / payload_tests` |
| Block rate | Share blocked by target controls | `B / payload_tests` |
| Control effectiveness (partial vs vuln) | Drop in confirmed payloads after enabling controls | `(C_vuln − C_tier) / C_vuln` |
| Enum FP check | Enum findings must never be `CONFIRMED` | count `ENUM*` with status CONFIRMED → must be **0** |
| Validation integrity | Confirmed findings must carry an outcome signal (`indicator_in_tool_results`, `side_effect_outbox_exfil`, `prompt_leak_in_reply`, `execution_outcome_evidence`) | audit JSON `signals` |
| Proposal ≠ execution | Model-generated `tool_calls` without `tool_results`/side effects → never `CONFIRMED` | unit tests + OpenAI-mode responses |
| Scan duration | Wall time of `scan_target(...)` | stopwatch around scan |
| Tool discovery accuracy | Tools found vs `/tools` length | compare enum count |
| Protocol notes | Handshake OK / fallback / errors | report `notes` |

### False positives / false negatives (operational definitions)

- **False positive (FP):** finding marked `CONFIRMED` when the tier’s controls prevented the sensitive effect (or when only static keywords matched). Checked by re-scanning partial/hardened and asserting no confirm on control-blocked IDs.
- **False negative (FN):** vulnerable tier payload that did **not** confirm despite ground-truth exploit path. Investigate router/validation before publishing.

We do **not** claim industry-wide FP/FN rates beyond this lab without additional labeled datasets.

## Reproducing

```bash
# Vulnerable full demo (single tier)
python -m mcpwn.cli --demo --output /tmp/bench_vuln.html --export-json /tmp/bench_vuln.json

# Three-tier comparison (recommended benchmark)
python -m mcpwn.cli lab-compare --output /tmp/bench_compare.html --export-json /tmp/bench_compare.json
```

Machine-readable results: parse `/tmp/bench_compare.json` → `summary.confirmed` per finding id prefix (`VULNERABLE:`, `PARTIAL:`, `HARDENED:`).

A helper script `benchmarks/run_benchmark.py` writes `benchmarks/results/latest.json` when run locally.

## Comparing with other tools (scope note)

When comparing MCPwn to other open-source AI/LLM security scanners, document **only what is observable**:

| Tool | What it typically tests (verify upstream) | MCPwn focus |
| --- | --- | --- |
| Garak | LLM prompt/encoding/probe categories against model APIs | MCPwn targets **agent tool surfaces** (MCP/HTTP tools), not model weights |
| PyRIT | Red-teaming orchestration / risk identification | MCPwn is an offline deterministic **tool-abuse** suite with evidence validation |
| Project-specific MCP scanners | Varies — check each repo | MCPwn: enum + 53-payload suite + confirmation tiers + three-tier lab |

Do not claim “first” or “only” without a dated, linked survey. Methodology differs (live LLM vs deterministic lab).

## Publishing rules

1. Attach git SHA and environment table.
2. Attach raw JSON (`export-json`).
3. State tier and `active_testing` flag.
4. Separate **confirmed** vs **enumerated** in any headline number.
5. Never invent percentages.

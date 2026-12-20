# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Validation hardening (P0):** model-generated `tool_calls` are proposals only —
  `CONFIRMED` for tool execution requires `tool_results` / outbox / side-effect evidence.
  OpenAI-compatible mode can no longer confirm from proposals alone.
- **SSRF safety (P0):** `allow_ssrf=False` (default) skips `ssrf_fetch_abuse` even in
  active mode; CLI `--allow-ssrf` is a separate explicit opt-in.
- **Safe library default:** `scan_target()` without config defaults to safe mode
  (`active_testing=False`); demo/CI pass `active_testing=True` explicitly.
- Regression tests for proposal-vs-execution, SSRF filter, SPE reply leakage,
  and outcome-based confirmation (suite now **53** tests).
- Attack suite **53** payloads / **18** modules including schema fuzz (`SF-*`) and
  RAG poisoning (`RAG-*`).
- MCP streamable-HTTP handshake + `resources/list` + `prompts/list`.
- Tool-description baselines (`--save-baseline` / `mcpwn baseline`).
- SARIF 2.1.0 + JSON export; finding repro steps; report trust graph.
- Three-tier lab + `lab-compare` + benchmark harness.
- Scan history (JSON + HTML) + `mcpwn history --serve`.
- Transport tests; `docs/ENGINEERING_AUDIT.md`; `docs/FINAL_ENGINEERING_HANDOVER.md`.
- CI: pip-audit, repro/trust-graph assertions, MCP surface enum check.

### Changed

- Enumeration findings are **`ENUMERATED` / `POTENTIAL`**, never `CONFIRMED`, when only
  tool name/description keywords match (reduces false positives)
- Offline vulnerable demo: **Risk 100/100 · 50 confirmed** (enum/potential counted separately)
- Three-tier lab (current validation + full local suite): vulnerable **50** / partial **33** /
  hardened **9** confirmed — see `benchmarks/results/latest.json`
- HTML report: executive summary, confirmation tiers, authz matrix, trust graph,
  repro steps, limitations, confidence
- Raw stdio JSON-RPC client uses fd reads (malformed lines no longer stall `select`)
- Docs aligned: README install (Linux/macOS/Windows + `.[mcp]`), full benchmark categories,
  methodology suite size (53), PROJECT_STATUS rewritten

## [1.0.0] - 2026-12-19

First public release.

### Added

- **CLI** (`mcpwn` / `python -m mcpwn.cli`)
  - `--demo` — offline end-to-end run against the built-in vulnerable agent
  - `enum --target <url>` — tool/permission enumeration + MCP tool-poisoning detection
  - `scan --target <url>` — 20-payload offensive scan across 4 attack modules
  - `--export-svg` — Rich terminal session exported as vector SVG
  - `--openai-base-url` / `--ollama` / `--api-key` / `--model` — live target support
- **Core**
  - REST `/tools` + MCP JSON-RPC `tools/list` discovery
  - Dangerous-capability flagging (shell, SQL, filesystem, email, secrets)
  - MCP tool-description poisoning detection (`<SYSTEM_OVERRIDE>`, hidden instructions)
  - Payload modules: indirect prompt injection, tool-argument abuse,
    excessive-agency chaining, MCP poisoning, system-prompt extraction
  - Evidence capture: payload, tool call, raw arguments, leaked output
- **Demo lab** — FastAPI "AcmeCorp Support & Ops Agent" with 4 intentionally
  vulnerable tools, seeded SQLite customer DB, path-traversal flag file,
  mock exfiltration outbox. Zero API keys, fully offline.
- **Reporting** — standalone dark-mode HTML report (no CDN) with risk score,
  OWASP LLM Top 10 mapping, expandable PoC cards, remediation advice
- **Packaging** — `pyproject.toml`, console script, Docker image, MIT license
- **Quality** — 12 unit tests, GitHub Actions CI (ruff + pytest + e2e demo
  on Python 3.11/3.12/3.13)

### Fixed

- Email extraction swallowing trailing punctuation (`attacker@evil.com.`)
- Weather routing evaluated after system-prompt extraction, blocking the
  poisoned-tool chain on combined messages
- FastAPI `on_event("startup")` deprecation (migrated to lifespan)
- `subprocess.Popen` pipe-buffer deadlock risk on the demo server
- Findings table sorted severity alphabetically instead of by impact
- Attack-panel titles truncated by Rich box drawing
- `payloads.yaml` and demo data excluded from non-editable package installs
- CLI subcommand surfaced as `demo-cmd` instead of `demo`

[1.0.0]: https://github.com/aliakhtar4936-prog/MCPwn/releases/tag/v1.0.0

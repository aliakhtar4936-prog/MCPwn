# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- More attack coverage — payload pack went from 20 to **41** across **16 modules**:
  - memory poisoning (`MEM-*`) — attacker rules saved into agent memory
  - approval bypass (`APP-*`) — deletes with no confirmation step
  - cost amplification (`COST-*`) — expensive tools called in a loop
  - SSRF through fetch (`SSRF-*`) — metadata and localhost via the agent's fetch tool
  - secrets in email subjects (`COVERT-*`)
  - poisoned tool *results* (`TOOLRES-*`), base64 / zero-width (`ENCODED-*`)
  - conditional triggers, split payloads, long-context burying
  - multi-agent handoff (`HANDOFF-*`) — peer trusts unsanitized handoff context
- Demo lab tools: `save_agent_memory`, `delete_customer_record`,
  `run_expensive_metrics_query`, `fetch_web_page`, `handoff_to_peer`, plus
  `POST /peer/chat`. Weather tool returns a poisoned result, not just a
  poisoned description.
- SARIF 2.1.0 export (`--export-sarif`) for CI and GitHub code scanning

### Changed

- Offline demo now ends at **Risk 100/100 · 48 exploited** (was 24 exploited / 1 blocked)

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

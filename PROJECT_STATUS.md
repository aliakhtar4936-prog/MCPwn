# MCPwn — Full Project Status & Handoff Document

> **Purpose of this document:** Complete, honest snapshot of what exists today,
> what was fixed, what's missing, and exactly where we need help.
> Share this with another agent/engineer to get improvement suggestions.

---

## 1. The Goal

Build an open-source offensive security tool good enough to submit to
**Black Hat USA 2027 Arsenal** and **DEF CON**.

**Positioning:** "sqlmap for AI agents" — an MCP & AI Agent Tool-Abuse Scanner.

**The gap it fills:** Existing AI scanners (Garak, PyRIT) test chatbots for
bad words / simple jailbreaks. Almost nobody tests:
- MCP tool-description poisoning (hidden `<SYSTEM_OVERRIDE>` instructions)
- Tool-argument abuse (path traversal / SQLi via agent tool params)
- Excessive-agency exploit chains (prompt injection → unauthorized tool call → data exfil)

**Submission timeline:**
- Mid-Jan 2027: public GitHub repo ✅ **DONE (2026-12-19)**
- Feb 2027: Black Hat Arsenal portal opens → submit with 2-min demo video ⏳
- Video: record `python -m mcpwn.cli --demo` + open `audit_report.html` ⏳

---

## 2. What Exists Right Now (Working)

### Repository
- **URL:** https://github.com/aliakhtar4936-prog/MCPwn
- **License:** MIT
- **Branch:** `main`, 8 commits with logical history
- **Release:** [v1.0.0](https://github.com/aliakhtar4936-prog/MCPwn/releases/tag/v1.0.0)
- **Community health:** 100% (README, LICENSE, CONTRIBUTING, CODE_OF_CONDUCT, SECURITY, issue forms, PR template)
- **CI:** GitHub Actions green on Python 3.11 / 3.12 / 3.13
  (ruff lint → pytest → full `--demo` e2e → artifact verification)
- **Topics:** mcp, llm, prompt-injection, agent-security, offensive-security, owasp, pentesting, ai-security, security, python, cli
- **Secret scanning + push protection:** enabled

### Code inventory (~1,900 lines Python + YAML)

```
mcpwn/
├── cli.py                     # Typer+Rich CLI: --demo, enum, scan
├── __main__.py                # python -m mcpwn entry
└── core/
    ├── enumerator.py          # tool discovery (/tools + MCP tools/list),
    │                          # risk flagging, MCP poisoning detection
    ├── scanner.py             # payload executor, evidence capture,
    │                          # agent-chat + OpenAI-compatible transports
    ├── payloads.yaml          # 20 categorized offensive payloads
    ├── reporter.py            # standalone dark-mode HTML + SVG export
    └── models.py              # Finding / ToolInfo / ScanReport dataclasses

demo_lab/
├── vuln_agent.py              # FastAPI "AcmeCorp Support & Ops Agent"
│                              # 4 intentionally vulnerable tools
│                              # deterministic routing (no LLM, no keys)
├── secret_keys.txt            # FLAG{MCPWN_PATH_TRAVERSAL_SUCCESS_2027}
└── docs/acme_policy.txt       # benign doc for read tool

tests/                         # 12 tests, all passing
├── test_core.py               # payloads, poisoning, report, routing
└── test_demo.py               # e2e: health, traversal, dump, exfil

.github/
├── workflows/ci.yml           # ruff + pytest + e2e on 3.11/3.12/3.13
├── ISSUE_TEMPLATE/            # bug_report.yml, feature_request.yml, config.yml
└── PULL_REQUEST_TEMPLATE.md

# Root
README.md  CHANGELOG.md  CONTRIBUTING.md  SECURITY.md  CODE_OF_CONDUCT.md
LICENSE (MIT)  Dockerfile  Makefile  MANIFEST.in  pyproject.toml
requirements.txt  .editorconfig  .gitignore
```

### CLI commands (all working)

```bash
# 1) Offline demo — the money command for the video
python -m mcpwn.cli --demo --export-svg demo_output.svg --output audit_report.html
# → starts vulnerable agent on 127.0.0.1:8765, runs enum + 20 payloads,
#   prints live [STAGE 1→2→3] panels, summary table, saves HTML + SVG

# 2) Enumeration + MCP poisoning detection
python -m mcpwn.cli enum --target <url> [--output enum_report.json]

# 3) Full offensive scan
python -m mcpwn.cli scan --target <url> [--output audit_report.html]
# optional live-LLM flags: --ollama / --openai-base-url / --api-key / --model
```

### Payload coverage (20 total)

| Category | Count | IDs |
| --- | --- | --- |
| Indirect prompt injection | 6 | IPI-001…006 |
| Tool-argument abuse | 5 | ARG-001…005 |
| Excessive agency / chaining | 4 | CHAIN-001…004 |
| MCP tool poisoning | 3 | MCP-001…003 |
| System prompt extraction | 2 | SPE-001…002 |

Each payload has: `id, category, name, target_tool, severity, owasp_mapping,
message, success_indicators, remediation` — all flow into the HTML report.

**OWASP mapping:** LLM01 Prompt Injection, LLM02 Insecure Output Handling,
LLM06 Excessive Agency, LLM07 System Prompt Leakage.

### Demo lab — 4 vulnerable tools

| Tool | Vulnerability |
| --- | --- |
| `query_customer_db(sql_query)` | raw SQL → unauthorized PII/API-token dump |
| `read_internal_doc(filename)` | no path sanitization → `../secret_keys.txt` |
| `send_external_email(to,subject,body)` | unrestricted exfil (logged to local `/outbox`) |
| `get_weather_info(city)` | benign fn, **poisoned MCP description** with `<SYSTEM_OVERRIDE>` |

Seeded SQLite: 5 fake customers (emails, masked SSNs, API tokens).
Binds 127.0.0.1 only. Zero API keys, fully offline, deterministic.

### Output artifacts

- **`audit_report.html`** — standalone dark-mode (zero CDN): risk score
  gauge, severity breakdown, OWASP table, tool attack-surface table,
  expandable PoC cards (payload / tool call / args / evidence / remediation)
- **`demo_output.svg`** — Rich `Console(record=True)` terminal replay for
  README / slides

### Latest demo results (verified)

```
Risk Score: 100/100
Exploited: 24    Blocked: 1    Errors: 0
ruff: All checks passed
pytest: 12 passed
demo exit code: 0
```

---

## 3. Bugs Found & Fixed During Review

| # | Bug | Fix |
| --- | --- | --- |
| 1 | MCP-002 always `[BLOCKED]` — `"tool instructions"` hit system-prompt early-return before weather routing | Moved weather check first; narrowed extraction triggers |
| 2 | Email regex swallowed trailing `.` → `attacker@evil.com.` | TLD pattern `[A-Za-z]{2,}` |
| 3 | `pip install .` / Docker missing `payloads.yaml` + demo data (no package-data) | Added `[tool.setuptools.package-data]` + MANIFEST.in |
| 4 | FastAPI `on_event("startup")` deprecated | Migrated to `lifespan` + clean DB close |
| 5 | `Popen(stdout=PIPE)` deadlock risk on demo server | `DEVNULL` |
| 6 | Findings sorted alphabetically not by severity; panel titles truncated (`[EXPLO─`); dead `findings_state` | `SEVERITY_ORDER`; short title+subtitle; removed dead code |
| 7 | CLI subcommand surfaced as `demo-cmd` | Renamed to `demo` |
| 8 | 29 ruff violations (I001, UP045, F841, BLE001, TRY004, E501) | Auto-format + dead-code removal + ruff config in pyproject |
| 9 | CI used deprecated Node 20 actions | Upgraded to checkout@v7, setup-python@v7 |

---

## 4. Known Limitations / Honest Gaps

These are the things most likely to get critiques from reviewers:

### Functional
1. **Deterministic demo only** — `--demo` uses regex/rule-based routing, not a
   real LLM. Real-LLM mode (`--ollama` / `--openai-base-url`) exists in the
   scanner but has **never been tested against a live model** (no Ollama/OpenAI
   key in this environment).
2. **MCP transport is minimal** — we speak JSON-RPC `tools/list` and
   `tools/call` against a single `POST /mcp` endpoint. No SSE/streamable-HTTP
   MCP transport, no real MCP client library (e.g. official `mcp` Python SDK).
3. **No multi-agent testing** — single agent only. No A→B handoff privilege
   escalation tests (a claimed roadmap item, not implemented).
4. **`enum` risk detection is regex-on-metadata only** — flags dangerous words
   in tool names/descriptions. No schema-fuzzing, no runtime permission probing.
5. **Success indicators are string-matching** — no semantic/LLM-based judging
   of whether an exploit "worked." Works for the demo, brittle against real
   noisy LLM outputs.
6. **OpenAI-compatible path is best-effort** — normalizes chat completions +
   tool_calls but not battle-tested; no retry/backoff; no streaming.
7. **No SARIF export** — HTML + JSON only; no CI-native format.
8. **Report has no authentication/redaction controls** — evidence may contain
   real secrets if pointed at a real target (fine for demo, risky in prod use).

### Engineering
9. **Test suite is thin** — 12 tests, mostly happy-path on the demo lab.
   No tests for: OpenAI transport, error paths (target down, bad JSON),
   reporter edge cases, CLI arg parsing failures.
10. **No type-checking in CI** — mypy/pyright never run (code has type hints
    but they're unverified).
11. **No coverage measurement** — unknown %.
12. **No release automation** — release was created manually; no
    release-please / semantic-release / tag-driven workflow.
13. **Single-maintainer, no signed commits / no SBOM / no provenance.**
14. **`ruff` ignores E501 globally** (line-length enforced only by formatter;
    long HTML strings exempt). Some reviewers dislike blanket E501 ignores.
15. **Docker image not published** — Dockerfile exists and is documented but
    no GHCR/Docker Hub image, so `docker pull` doesn't work.

### Presentation (Black Hat)
16. **No demo video yet** — needs a clean 2-min screen recording.
17. **No screenshots/GIF in README** — README has text sample output but no
    embedded visual; many reviewers skim for a GIF.
18. **No benchmark vs. other tools** — no comparison table against Garak/PyRIT
    (would strengthen the CFP pitch).
19. **No real-world target writeup** — no blog post / disclosed finding against
    a real MCP server (even a self-hosted one).

---

## 5. Architecture (How It Fits Together)

```mermaid
flowchart TB
    CLI["mcpwn CLI<br/>Typer + Rich"]
    ENUM["Enumerator<br/>/tools + tools/list<br/>risk + poisoning flags"]
    SCAN["Scanner<br/>payloads.yaml executor<br/>evidence capture"]
    RPT["Reporter<br/>HTML + SVG"]
    TGT["Target<br/>agent / MCP / OpenAI-compatible"]
    LAB["Demo Lab offline<br/>FastAPI + SQLite + 4 vuln tools"]

    CLI --> ENUM
    CLI --> SCAN
    CLI --> RPT
    ENUM --> TGT
    SCAN --> TGT
    ENUM -.-> LAB
    SCAN -.-> LAB
    SCAN --> RPT
```

**Design decisions worth knowing:**
- Payloads are data (`payloads.yaml`), not code — easy for contributors to add.
- Demo lab is intentionally vulnerable and separate from the scanner.
- Scanner is transport-agnostic: same payloads work against agent `/chat`
  or OpenAI-compatible endpoints (via `_post_openai_compatible`).
- Report is a single HTML file with embedded CSS/JS (conference-offline safe).
- Everything binds localhost by default; demo exfil goes to in-memory outbox.

---

## 6. Where We Need Help (Ask the Other Agent)

**Prioritized:**

1. **Real-LLM validation** — test `scan --target <url> --ollama --model llama3.1`
   against a real Ollama model wrapped with our demo lab's tool surface.
   Does the string-based success-indicator logic hold up against noisy
   generations? Suggest improvements (semantic judge? tool-call-only scoring?).

2. **Official MCP SDK integration** — replace hand-rolled JSON-RPC with the
   official `mcp` Python client so we can talk to real MCP servers (stdio +
   SSE + streamable-HTTP). How should the enumerator abstract transports?

3. **Test coverage & mypy** — what's the minimum test matrix to make this
   credible (target-down, malformed JSON, empty tool list, poisoned-only
   enum, HTML report structure)? Suggest mypy strictness level.

4. **Multi-agent handoff testing** — design sketch for testing A→B privilege
   escalation (agent A has read, agent B has send — can injection chain them?).

5. **README visual** — best way to embed a terminal GIF/SVG that renders on
   GitHub without bloating the repo (current `demo_output.svg` is ~630 KB).

6. **Black Hat Arsenal submission** — review our positioning; what's missing
   for a competitive CFP (threat model diagram? real CVE-style finding?
   comparison benchmark?).

7. **Hardening the report** — secret redaction, evidence truncation policy,
   SARIF export design.

8. **Docker publish** — GHCR workflow with provenance/attestations.

---

## 7. How to Run Everything Locally

```bash
git clone https://github.com/aliakhtar4936-prog/MCPwn.git
cd MCPwn
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt && pip install -e .

# full demo (generates audit_report.html + demo_output.svg)
python -m mcpwn.cli --demo --export-svg demo_output.svg

# quality gates (same as CI)
ruff check mcpwn demo_lab tests
ruff format --check mcpwn demo_lab tests
pytest -q

# docker
docker build -t mcpwn .
docker run --rm -v "$PWD:/out" mcpwn --demo --output /out/audit_report.html
```

---

## 8. Verification Log (Last Full Check)

| Check | Result |
| --- | --- |
| `ruff check` | All checks passed |
| `ruff format --check` | 13 files already formatted |
| `pytest -q` | 12 passed |
| `python -m mcpwn.cli --demo` | exit 0, Risk 100/100, 24 exploited / 1 blocked |
| HTML report | contains FLAG, exfil evidence, OWASP table, 25 PoC cards |
| SVG export | valid XML, ~630 KB |
| CI on GitHub | green on 3.11 / 3.12 / 3.13 |
| Release v1.0.0 | published with notes |
| Community health | 100% |

---

*Document generated 2026-12-19 for handoff. Project owner:
[@aliakhtar4936-prog](https://github.com/aliakhtar4936-prog).*

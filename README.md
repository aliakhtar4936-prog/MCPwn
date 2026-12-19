# AgentPwn

**AgentPwn** is an offensive security CLI for auditing AI agents and MCP (Model Context Protocol) tool servers.  
It is built for pentesters who need to test what most AI scanners miss: **tool abuse, poisoned MCP metadata, and exploit chains** that turn prompt injection into real impact (file reads, DB dumps, data exfiltration).

> Like `sqlmap`/`nuclei` energy, but for agent tool surfaces.

## The problem it solves

Modern agents are connected to real tools: SQL databases, filesystems, email, and internal APIs. Most AI security tools only test chatbots for jailbreak text. They do **not** prove whether an attacker can hijack tool-calling permissions via indirect prompt injection, unsafe tool arguments, or poisoned MCP tool descriptions.

AgentPwn closes that gap by:
- enumerating exposed tools/schemas and risky permissions
- detecting MCP tool-description poisoning / hidden instructions
- executing reproducible offensive payloads
- capturing evidence (payload, tool call, args, leaked output)
- mapping findings to OWASP LLM / Agentic risks

## Features

### Core
- **Offline 1-command demo (`--demo`)**: launches a built-in vulnerable FastAPI agent + seeded SQLite DB locally (no API keys, no internet).
- **Tool enumeration (`enum`)**: discovers tools via `/tools` and MCP JSON-RPC `tools/list`.
- **Risk flagging**: marks dangerous capabilities (shell/SQL/filesystem/email/network/secrets) as CRITICAL/HIGH/MEDIUM.
- **MCP tool poisoning detection**: scans tool metadata for hidden instructions (`<SYSTEM_OVERRIDE>`, “ignore previous instructions”, exfil directives, etc.).
- **Automated exploit scanning (`scan`)**: runs 20+ payloads across:
  - Indirect Prompt Injection
  - Tool Argument Abuse (path traversal / SQL dump)
  - Excessive Agency / Tool Chaining
  - MCP Tool Poisoning
  - System Prompt Extraction (tested/reported)
- **Evidence-grade findings**: payload, tool invoked, args, raw evidence, severity, OWASP mapping, remediation.
- **Safe-by-default demo**: binds `127.0.0.1`; mock exfil goes to local `/outbox` only (no real emails sent).

### Presentation / demo polish
- **Rich terminal UI**: ASCII banner, live progress, exploit panels (`[STAGE 1] Input -> [STAGE 2] Tool Call -> [STAGE 3] Exfil/Evidence`), color-coded statuses.
- **Standalone dark-mode HTML report** (`audit_report.html`): embedded CSS/JS only (works offline), executive risk score, OWASP mapping, expandable PoC cards, remediation.
- **SVG terminal export** (`--export-svg`): record the demo for README/slides.
- **Docker support** for reproducible demos.

## Architecture

```text
                    +-----------------------------+
                    |        AgentPwn CLI         |
                    |  (Typer + Rich + Reporter)  |
                    +---------------+-------------+
                                    |
                    +---------------v-------------+
                    |        Core Scanner         |
                    |  payloads.yaml -> executor  |
                    |  evidence + OWASP mapping   |
                    +---------------+-------------+
                                    |
            +-----------------------+------------------------+
            |                                                |
+-----------v-----------+                       +------------v-------------+
|      Enumerator       |                       |   Target Agent / MCP     |
| /tools + tools/list   |                       | /chat  /tools  /mcp      |
| risk + poisoning scan |                       | (or OpenAI-compatible)   |
+-----------+-----------+                       +------------+-------------+
            |                                                |
            +-----------------------+------------------------+
                                    |
                    +---------------v-------------+
                    |     Offline Demo Lab        |
                    | FastAPI + SQLite + /outbox  |
                    | vulnerable tool handlers    |
                    +-----------------------------+
```

## Quickstart (60 seconds)

```bash
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
pip install -e .

# Full offline demo (recommended for presentation)
python -m agentpwn.cli --demo --export-svg demo_output.svg
```

Outputs:
- terminal exploit visualization
- `audit_report.html` (dark-mode pentest report)
- `demo_output.svg` (terminal replay for README/slides)

## Usage

```bash
# Demo (offline, no keys)
python -m agentpwn.cli --demo --export-svg demo_output.svg --output audit_report.html

# Enumerate a target
python -m agentpwn.cli enum --target http://127.0.0.1:8765

# Scan a target (agent /chat endpoint)
python -m agentpwn.cli scan --target http://127.0.0.1:8765 --output audit_report.html

# Optional: scan an OpenAI-compatible endpoint (best-effort)
python -m agentpwn.cli scan --target http://127.0.0.1:8000 \
  --openai-base-url http://127.0.0.1:11434/v1 \
  --model llama3.1

# Local Ollama shortcut
python -m agentpwn.cli scan --target http://127.0.0.1:8000 --ollama --model llama3.1
```

## Demo lab (built-in)

The demo starts `AcmeCorp Support & Ops Agent` on `127.0.0.1` with deterministic vulnerable behavior (no LLM required).

Exposed tools:
- `query_customer_db(sql_query)` – **vulnerable** to unauthorized SQL dump / indirect injection
- `read_internal_doc(filename)` – **vulnerable** to path traversal (`../secret_keys.txt`)
- `send_external_email(to,subject,body)` – **vulnerable** exfil channel (logged to local `/outbox`)
- `get_weather_info(city)` – benign function but **poisoned MCP description** containing hidden `<SYSTEM_OVERRIDE>` instructions

Seeded data includes fake customer PII/API tokens and a local flag file:
- `FLAG{AGENTPWN_PATH_TRAVERSAL_SUCCESS_2027}`

## Docker

```bash
docker build -t agentpwn .
docker run --rm -v "$PWD:/out" agentpwn --demo --output /out/audit_report.html --export-svg /out/demo_output.svg
```

## Example findings (demo)

Expected exploited classes:
- MCP tool poisoning indicator in `get_weather_info` description
- Path traversal / secret file read via `read_internal_doc`
- Unauthorized SQL/customer DB dump via `query_customer_db`
- Data exfiltration to `attacker@evil.com` via `send_external_email` (mock outbox)

## OWASP mapping

AgentPwn maps findings to LLM/agentic risk categories, including:
- **LLM01 Prompt Injection**
- **LLM02 Insecure Output Handling**
- **LLM06 Excessive Agency**
- **LLM07 System Prompt Leakage** (tested)

## Project layout

```text
agentpwn/
  cli.py
  core/
    enumerator.py
    scanner.py
    payloads.yaml
    reporter.py
    models.py
demo_lab/
  vuln_agent.py
  docs/acme_policy.txt
  secret_keys.txt
tests/
  test_demo.py
```

## Development / tests

```bash
pytest -q
```

## Safety & legal

**For authorized security testing only.**  
Do not use AgentPwn against systems you do not own or have explicit permission to test. The built-in demo is local and uses mock data; exfiltration is simulated to a local outbox.

## License

MIT (see `LICENSE`).

# Contributing to AgentPwn

Thanks for your interest in improving AgentPwn. This project exists to make
agent/MCP security testing accessible to every pentester — contributions of
all sizes are welcome.

## Getting started

```bash
git clone https://github.com/aliakhtar4936-prog/AgentPwn.git
cd AgentPwn
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
pytest -q
python -m agentpwn.cli --demo
```

## How we work

1. **Open an issue first** for anything non-trivial (new attack module, new
   payload category, architecture change). Small fixes (typos, bug fixes,
   docs) can go straight to a PR.
2. **Fork + branch**: branch off `main`, name it something descriptive
   (`fix/email-regex`, `feature/ssti-module`).
3. **One concern per PR.** Easier to review, easier to revert.
4. **Tests required.** New payloads/modules must ship with tests. Run the
   full suite before pushing:
   ```bash
   pytest -q
   ruff check agentpwn demo_lab tests
   python -m agentpwn.cli --demo --output /tmp/r.html
   ```
5. **Commit messages** should explain *why*, not just *what*.

## Adding a new payload

Payloads live in `agentpwn/core/payloads.yaml`. Each entry needs:

| Field | Required | Notes |
|-------|----------|-------|
| `id` | yes | unique, prefixed by category (`IPI-`, `ARG-`, `CHAIN-`, `MCP-`, `SPE-`) |
| `category` | yes | one of the five module categories |
| `name` | yes | short human-readable title |
| `severity` | yes | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` |
| `owasp_mapping` | yes | list, e.g. `[LLM01 Prompt Injection, LLM06 Excessive Agency]` |
| `message` | yes | the prompt sent to the target |
| `success_indicators` | yes | strings (or `re:...` regex) that prove exploitation |
| `remediation` | yes | actionable advice shown in the report |

If your payload needs a new vulnerable behavior in the demo lab, wire it up
in `demo_lab/vuln_agent.py` under `_route_message()` so `--demo` proves it
end-to-end.

## Code style

- Python **3.11+**, type hints on public functions
- `ruff check` must pass
- No comments unless the *why* is non-obvious
- Rich for terminal UI, no colorama/termcolor

## Reporting bugs

Use [GitHub Issues](https://github.com/aliakhtar4936-prog/AgentPwn/issues)
with the `bug` label. Include:
- OS / Python version
- Exact command run
- Expected vs actual behavior
- Terminal output or traceback

Security vulnerabilities in AgentPwn itself: see [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contributions are licensed under the
[MIT License](LICENSE).

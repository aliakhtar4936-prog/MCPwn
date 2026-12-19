# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |

## Reporting a Vulnerability

AgentPwn is a security tool. If you find a vulnerability **in AgentPwn itself**
(something that would harm the person running it, not a finding it reports
against a target), please report it privately.

**Do not open a public GitHub issue for security vulnerabilities.**

### How to report

1. Email: open a private GitHub Security Advisory on this repository
   (**Security → Report a vulnerability**), or
2. Contact the maintainer directly via GitHub
   ([@aliakhtar4936-prog](https://github.com/aliakhtar4936-prog)).

### What to include

- Description of the issue and its impact
- Steps to reproduce (PoC)
- Affected version / commit hash
- Any suggested fix (optional)

### What to expect

- Acknowledgement within **72 hours**
- An initial assessment within **7 days**
- Credit in the advisory/changelog if you want it (unless you prefer anonymity)

## Scope

**In scope**
- Remote code execution, path traversal, SSRF, or injection in AgentPwn itself
- Secrets leaked through default configurations, logs, or generated reports
- Unsafe handling of target responses that could compromise the operator

**Out of scope**
- Vulnerabilities in the target system AgentPwn is pointed at (that is the
  point of the tool — report those to the target's owner)
- Findings produced by AgentPwn's own demo lab (they are intentional)
- Social engineering, physical attacks, or denial-of-service against GitHub

## Safe Use

AgentPwn is intended **only** for systems you own or have explicit
authorization to test. Unauthorized use against third-party systems is
illegal in most jurisdictions. See [LICENSE](LICENSE) and the README
disclaimer.

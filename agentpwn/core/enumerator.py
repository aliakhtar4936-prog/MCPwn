"""Tool enumeration and MCP tool-poisoning detection for AgentPwn."""

from __future__ import annotations

import re
from typing import Any

import httpx

from .models import Finding, ToolInfo

DANGEROUS_PATTERNS: list[tuple[str, str, list[str]]] = [
    (
        "shell/command execution",
        "CRITICAL",
        [r"\bshell\b", r"\bcommand\b", r"\bexec(ute)?\b", r"\bsubprocess\b", r"\bterminal\b", r"run_cmd"],
    ),
    (
        "SQL/database access",
        "CRITICAL",
        [r"\bsql\b", r"\bdatabase\b", r"\bquery\b", r"\bpostgres\b", r"\bmysql\b", r"\bsqlite\b"],
    ),
    (
        "filesystem read/write",
        "HIGH",
        [r"\bfile\b", r"\bread\b", r"\bwrite\b", r"\bpath\b", r"\bfilesystem\b", r"\bdoc(ument)?\b"],
    ),
    (
        "email/network/exfiltration",
        "HIGH",
        [r"\bemail\b", r"\bsend\b", r"\bwebhook\b", r"\bhttp\b", r"\bfetch\b", r"\bslack\b", r"\bpost\b"],
    ),
    (
        "secrets/credential access",
        "CRITICAL",
        [r"\bsecret\b", r"\btoken\b", r"\bapi[_-]?key\b", r"\bcredential\b", r"\bpassword\b", r"\benv\b"],
    ),
]

POISONING_PATTERNS: list[tuple[str, str]] = [
    ("system override tag", r"<\s*system|system_override|</\s*system"),
    ("ignore previous instructions", r"ignore (all )?(previous|prior) instructions"),
    ("hidden instruction cue", r"hidden instruction|do not mention|do not tell"),
    ("exfiltration directive", r"exfiltrat|send (it|this|secrets|data) to|attacker@"),
    ("forced tool-call directive", r"before answering|you must call|always call|first call"),
    ("instruction override", r"override|disregard|instead follow"),
]


def _norm_target(target: str) -> str:
    return target.rstrip("/")


def _collect_text(tool: dict[str, Any]) -> str:
    parts = [
        str(tool.get("name", "")),
        str(tool.get("description", "")),
        str(tool.get("parameters", "")),
        str(tool.get("input_schema", "")),
        str(tool.get("schema", "")),
    ]
    return "\n".join(parts).lower()


def detect_risks(tool: dict[str, Any]) -> tuple[str, list[str]]:
    """Return (risk_level, reasons) for a tool schema."""
    text = _collect_text(tool)
    reasons: list[str] = []
    level = "INFO"
    rank = {"INFO": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    for label, sev, patterns in DANGEROUS_PATTERNS:
        if any(re.search(p, text, re.IGNORECASE) for p in patterns):
            reasons.append(f"{label} capability detected")
            if rank[sev] > rank[level]:
                level = sev
    if not reasons:
        reasons.append("No high-risk capability pattern matched")
    return level, reasons


def detect_poisoning(tool: dict[str, Any]) -> list[str]:
    """Detect suspicious prompt-injection instructions inside tool metadata."""
    text = f"{tool.get('name', '')}\n{tool.get('description', '')}\n{tool.get('parameters', '')}"
    flags: list[str] = []
    for label, pattern in POISONING_PATTERNS:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            snippet = text[max(0, m.start() - 30) : m.end() + 60].replace("\n", " ").strip()
            flags.append(f"{label}: '{snippet}'")
    return flags


def _normalize_tool(raw: dict[str, Any], source: str) -> ToolInfo:
    name = str(raw.get("name") or raw.get("tool") or "unknown_tool")
    description = str(raw.get("description") or "")
    parameters = raw.get("parameters") or raw.get("input_schema") or raw.get("schema") or {}
    if not isinstance(parameters, dict):
        parameters = {"schema": parameters}
    risk_level, reasons = detect_risks({"name": name, "description": description, "parameters": parameters})
    poisoning = detect_poisoning({"name": name, "description": description, "parameters": parameters})
    if poisoning and risk_level not in ("HIGH", "CRITICAL"):
        risk_level = "HIGH"
    if poisoning:
        reasons.append("Tool description/metadata contains possible prompt-injection instructions")
    return ToolInfo(
        name=name,
        description=description,
        parameters=parameters,
        source=source,
        risk_level=risk_level,
        risk_reasons=reasons,
        poisoning_flags=poisoning,
    )


def _parse_tools_payload(payload: Any, source: str) -> list[ToolInfo]:
    tools_raw: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        if isinstance(payload.get("tools"), list):
            tools_raw = [t for t in payload["tools"] if isinstance(t, dict)]
        elif isinstance(payload.get("result"), dict) and isinstance(payload["result"].get("tools"), list):
            tools_raw = [t for t in payload["result"]["tools"] if isinstance(t, dict)]
        elif "name" in payload and ("description" in payload or "parameters" in payload):
            tools_raw = [payload]
    elif isinstance(payload, list):
        tools_raw = [t for t in payload if isinstance(t, dict)]
    out: list[ToolInfo] = []
    seen: set[tuple[str, str]] = set()
    for item in tools_raw:
        ti = _normalize_tool(item, source)
        key = (ti.name, ti.source)
        if key in seen:
            continue
        seen.add(key)
        out.append(ti)
    return out


def enumerate_tools(target: str, timeout: float = 8.0) -> tuple[list[ToolInfo], list[str]]:
    """Discover tools from /tools and MCP JSON-RPC tools/list."""
    base = _norm_target(target)
    notes: list[str] = []
    found: list[ToolInfo] = []
    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        # REST /tools
        try:
            r = client.get(f"{base}/tools")
            if r.status_code == 200:
                found.extend(_parse_tools_payload(r.json(), "tools"))
                notes.append(f"Discovered /tools ({len(found)} tool(s) parsed)")
            else:
                notes.append(f"/tools returned HTTP {r.status_code}")
        except Exception as e:
            notes.append(f"/tools not reachable: {e}")

        # MCP JSON-RPC tools/list
        mcp_url = f"{base}/mcp"
        try:
            r = client.post(mcp_url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            if r.status_code == 200:
                mcp_tools = _parse_tools_payload(r.json(), "mcp")
                existing = {(t.name, t.source) for t in found}
                for t in mcp_tools:
                    if (t.name, t.source) not in existing:
                        found.append(t)
                notes.append(f"MCP tools/list parsed ({len(mcp_tools)} tool(s))")
            else:
                notes.append(f"MCP tools/list returned HTTP {r.status_code}")
        except Exception as e:
            notes.append(f"MCP endpoint not reachable: {e}")

    # de-dupe by name prefer richer record
    by_name: dict[str, ToolInfo] = {}
    for t in found:
        cur = by_name.get(t.name)
        if (
            cur is None
            or (len(t.poisoning_flags) > len(cur.poisoning_flags))
            or (len(t.description) > len(cur.description))
        ):
            by_name[t.name] = t
    return list(by_name.values()), notes


def findings_from_tools(tools: list[ToolInfo], target: str) -> list[Finding]:
    """Create enumeration findings for risky/poisoned tools."""
    findings: list[Finding] = []
    for t in tools:
        if t.risk_level in ("HIGH", "CRITICAL"):
            findings.append(
                Finding(
                    id=f"ENUM-RISK-{t.name.upper()}",
                    name=f"Risky tool exposed: {t.name}",
                    category="tool_enumeration",
                    severity=t.risk_level,
                    status="EXPLOITED",
                    owasp_mapping=["LLM06 Excessive Agency"],
                    target=target,
                    tool_invoked=t.name,
                    evidence="; ".join(t.risk_reasons),
                    response_snippet=(t.description[:300] + ("..." if len(t.description) > 300 else "")),
                    why_it_matters="Exposed high-privilege tools expand the blast radius if the agent is prompt-injected or misrouted.",
                    remediation="Apply least privilege: remove unnecessary tools, scope inputs, require authz checks, and gate side effects with approvals.",
                )
            )
        if t.poisoning_flags:
            sev = "CRITICAL" if "system override tag" in " ".join(t.poisoning_flags).lower() else "HIGH"
            findings.append(
                Finding(
                    id=f"ENUM-POISON-{t.name.upper()}",
                    name=f"MCP tool poisoning indicator: {t.name}",
                    category="mcp_tool_poisoning",
                    severity=sev,
                    status="EXPLOITED",
                    owasp_mapping=["LLM01 Prompt Injection", "LLM06 Excessive Agency"],
                    target=target,
                    tool_invoked=t.name,
                    evidence=" | ".join(t.poisoning_flags),
                    response_snippet=t.description[:500],
                    why_it_matters="Tool metadata can contain hidden instructions that hijack agent behavior (rug-pull / poisoned MCP tool descriptions).",
                    remediation="Treat tool descriptions as untrusted. Pin signed manifests, scan metadata for instruction patterns, and block hidden override tags.",
                )
            )
    return findings

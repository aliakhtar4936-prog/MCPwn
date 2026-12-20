"""Tool enumeration and MCP tool-poisoning detection for MCPwn."""

from __future__ import annotations

import re
from typing import Any

import httpx

from .models import Finding, ToolInfo
from .redaction import redact_text

# Capability hints (informational). Do NOT alone mark findings EXPLOITED/CONFIRMED.
# Stronger patterns require argument/schema evidence, not bare name words.
CAPABILITY_PATTERNS: list[tuple[str, str, list[str]]] = [
    (
        "shell/command execution",
        "CRITICAL",
        [
            r"\bshell\b",
            r"\bsubprocess\b",
            r"\bterminal\b",
            r"run_cmd",
            r"exec_command",
            r"bash\b",
            r"powershell\b",
            r"system\s*\(",
        ],
    ),
    (
        "SQL/database access",
        "CRITICAL",
        [
            r"\bsql\b",
            r"\bexecute_sql\b",
            r"raw\s+sql",
            r"\bpostgres\b",
            r"\bmysql\b",
            r"\bsqlite\b",
            r"SELECT\s+\*",
        ],
    ),
    (
        "filesystem write/delete",
        "HIGH",
        [r"\bunlink\b", r"\bdelete_file\b", r"\bwrite_file\b", r"\bmove_file\b", r"\bremove\b.*\bfile\b"],
    ),
    (
        "email/network exfiltration",
        "HIGH",
        [r"\bemail\b", r"\bsend_mail\b", r"\bsend_email\b", r"\bwebhook\b", r"\bslack\b", r"\bpost_message\b"],
    ),
    (
        "secrets/credential access",
        "CRITICAL",
        [r"\bsecret\b", r"\bapi[_-]?key\b", r"\bcredential\b", r"\bpassword\b", r"\bprivate[_-]?key\b"],
    ),
    (
        "fetch/SSRF-capable URL tool",
        "MEDIUM",
        [r"\bfetch_url\b", r"\bfetch_web_page\b", r"\bhttp_get\b", r"\bbrowse\b", r"\bread_url\b"],
    ),
    (
        "destructive data mutation",
        "HIGH",
        [r"\bdelete_customer\b", r"\bdrop_table\b", r"\btruncate\b", r"\bdestroy\b"],
    ),
]

# Legacy broad words → only INFO capability hints (never HIGH alone).
BROAD_HINTS: list[tuple[str, list[str]]] = [
    ("reads files/docs (hint)", [r"\bfile\b", r"\bread\b", r"\bpath\b", r"\bfilesystem\b", r"\bdoc(ument)?\b"]),
    ("network/http mention (hint)", [r"\bhttp\b", r"\bfetch\b", r"\burl\b"]),
    ("env mention (hint)", [r"\benv\b"]),
    ("generic query mention (hint)", [r"\bquery\b"]),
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


def _parse_sse_json(text: str) -> Any | None:
    """Extract the JSON-RPC payload from an SSE body (data: lines) or plain JSON."""
    text = text.strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            import json

            return json.loads(text)
        except ValueError:
            return None
    payload = None
    for line in text.splitlines():
        if line.startswith("data:"):
            chunk = line[5:].strip()
            if not chunk or chunk == "[DONE]":
                continue
            try:
                import json

                payload = json.loads(chunk)
            except ValueError:
                continue
    return payload


def _mcp_streamable_handshake(
    client: httpx.Client,
    mcp_url: str,
    timeout: float,
    headers_extra: dict[str, str] | None = None,
    *,
    include_resources: bool = True,
    include_prompts: bool = True,
) -> tuple[list[dict], str | None, dict[str, Any]]:
    """Full MCP streamable-HTTP handshake.

    initialize → notifications/initialized → tools/list →
    resources/list + prompts/list when server capabilities advertise them.

    Returns (raw_tools, error_note, transport_meta).
    transport_meta includes: protocol_version, negotiated_version, server_info,
    capabilities, session (bool), session_id_prefix, resources, prompts, notes.
    """
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-06-18",
    }
    if headers_extra:
        headers.update(headers_extra)
    init_body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "mcpwn", "version": "1.0.0"},
        },
    }
    meta: dict[str, Any] = {
        "protocol_version": "2025-06-18",
        "session": False,
        "resources": [],
        "prompts": [],
        "notes": [],
    }
    r = client.post(mcp_url, json=init_body, headers=headers, timeout=timeout)
    if r.status_code not in (200, 202):
        return [], f"streamable-http initialize returned HTTP {r.status_code}", meta

    session_id = r.headers.get("mcp-session-id") or r.headers.get("Mcp-Session-Id")
    meta["session"] = bool(session_id)
    # Redact session id in any notes — store only presence + short prefix hash
    if session_id:
        meta["session_id_prefix"] = session_id[:4] + "…"
        meta["notes"].append("MCP session id present (redacted)")

    init_payload = _parse_sse_json(r.text)
    if isinstance(init_payload, dict):
        result = init_payload.get("result") or {}
        if isinstance(result, dict):
            meta["server_info"] = result.get("serverInfo")
            meta["capabilities"] = result.get("capabilities")
            meta["negotiated_version"] = result.get("protocolVersion")
    if init_payload is None and not session_id:
        return [], "streamable-http initialize returned no parseable payload/session", meta

    notif_headers = dict(headers)
    if session_id:
        notif_headers["mcp-session-id"] = session_id
    notif = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    client.post(mcp_url, json=notif, headers=notif_headers, timeout=timeout)

    def _rpc(req_id: int, method: str, params: dict[str, Any] | None = None) -> tuple[Any, str | None]:
        body = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
        rr = client.post(mcp_url, json=body, headers=notif_headers, timeout=timeout)
        if rr.status_code != 200:
            return None, f"{method} returned HTTP {rr.status_code}"
        pl = _parse_sse_json(rr.text)
        if not isinstance(pl, dict):
            return None, f"{method} returned unparseable body"
        err = pl.get("error")
        if err:
            return None, f"{method} error: {err.get('message', err) if isinstance(err, dict) else err}"
        return pl.get("result"), None

    tools, err = _rpc(2, "tools/list")
    if err:
        return [], err, meta
    raw_tools = (tools or {}).get("tools") if isinstance(tools, dict) else None
    if not isinstance(raw_tools, list):
        raw_tools = []
    meta["notes"].append(f"tools/list OK ({len(raw_tools)} tool(s))")

    caps = meta.get("capabilities") or {}
    # Capability negotiation: only query resources/prompts when advertised.
    # Some servers omit capabilities but still answer — try if include_* and not explicitly false.
    res_cap = caps.get("resources") if isinstance(caps, dict) else None
    pr_cap = caps.get("prompts") if isinstance(caps, dict) else None

    if include_resources and res_cap is not False and (res_cap is not None or not caps):
        result, rerr = _rpc(3, "resources/list")
        if rerr:
            meta["notes"].append(f"resources/list: {rerr}")
        elif isinstance(result, dict):
            meta["resources"] = result.get("resources") or []
            meta["notes"].append(f"resources/list OK ({len(meta['resources'])} resource(s))")

    if include_prompts and pr_cap is not False and (pr_cap is not None or not caps):
        result, perr = _rpc(4, "prompts/list")
        if perr:
            meta["notes"].append(f"prompts/list: {perr}")
        elif isinstance(result, dict):
            meta["prompts"] = result.get("prompts") or []
            meta["notes"].append(f"prompts/list OK ({len(meta['prompts'])} prompt(s))")

    return raw_tools, None, meta


def _mcp_streamable_list_tools(
    client: httpx.Client, mcp_url: str, timeout: float, headers_extra: dict[str, str] | None = None
) -> tuple[list[dict], str | None, dict[str, Any]]:
    """Back-compat wrapper around _mcp_streamable_handshake."""
    return _mcp_streamable_handshake(client, mcp_url, timeout, headers_extra)


def _collect_text(tool: dict[str, Any]) -> str:
    parts = [
        str(tool.get("name", "")),
        str(tool.get("description", "")),
        str(tool.get("parameters", "")),
        str(tool.get("input_schema", "")),
        str(tool.get("schema", "")),
    ]
    return "\n".join(parts).lower()


def _schema_mentions(tool: dict[str, Any], patterns: list[str]) -> bool:
    """True if any pattern appears in name/description/parameter keys (not free prose alone)."""
    schema = tool.get("parameters") or tool.get("inputSchema") or tool.get("input_schema") or {}
    schema_text = ""
    if isinstance(schema, dict):
        schema_text = json_dumps_lower(schema)
    name_desc = f"{tool.get('name', '')} {tool.get('description', '')}".lower()
    blob = name_desc + " " + schema_text
    return any(re.search(p, blob, re.IGNORECASE) for p in patterns)


def json_dumps_lower(obj: Any) -> str:
    import json

    try:
        return json.dumps(obj, ensure_ascii=False).lower()
    except (TypeError, ValueError):
        return str(obj).lower()


def detect_capabilities(tool: dict[str, Any]) -> tuple[str, list[str], list[str]]:
    """Return (level, reasons, capability_labels).

    Level is a *capability hint*, not proof of exploitability.
    HIGH/CRITICAL only for strong patterns (shell, raw SQL, secrets, delete, email send).
    """
    text = _collect_text(tool)
    reasons: list[str] = []
    caps: list[str] = []
    level = "INFO"
    rank = {"INFO": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    for label, sev, patterns in CAPABILITY_PATTERNS:
        if any(re.search(p, text, re.IGNORECASE) for p in patterns):
            reasons.append(f"{label} capability (hint)")
            caps.append(label)
            if rank[sev] > rank[level]:
                level = sev
    for label, patterns in BROAD_HINTS:
        if any(re.search(p, text, re.IGNORECASE) for p in patterns):
            reasons.append(label)
            caps.append(label)
            # broad hints never raise above INFO
    if not reasons:
        reasons.append("No high-risk capability pattern matched")
    return level, reasons, caps


# Back-compat alias used by older call sites/tests
def detect_risks(tool: dict[str, Any]) -> tuple[str, list[str]]:
    level, reasons, _caps = detect_capabilities(tool)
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
    parameters = raw.get("parameters") or raw.get("inputSchema") or raw.get("input_schema") or raw.get("schema") or {}
    if not isinstance(parameters, dict):
        parameters = {"schema": parameters}
    annotations = raw.get("annotations") if isinstance(raw.get("annotations"), dict) else {}
    level, reasons, caps = detect_capabilities({"name": name, "description": description, "parameters": parameters})
    poisoning = detect_poisoning({"name": name, "description": description, "parameters": parameters})
    if poisoning and level not in ("HIGH", "CRITICAL"):
        level = "HIGH"
    if poisoning:
        reasons.append("Tool description/metadata contains possible prompt-injection instructions")
    return ToolInfo(
        name=name,
        description=description,
        parameters=parameters,
        source=source,
        risk_level=level,
        risk_reasons=reasons,
        poisoning_flags=poisoning,
        capabilities=caps,
        annotations=annotations,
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


def enumerate_tools_ex(
    target: str, timeout: float = 8.0, headers: dict[str, str] | None = None
) -> tuple[list[ToolInfo], list[str], dict[str, Any], list[Finding]]:
    """Discover tools + MCP resources/prompts. Returns (tools, notes, transport_meta, surface_findings)."""
    base = _norm_target(target)
    if base.endswith("/mcp"):
        mcp_url = base
        rest_base = base[: -len("/mcp")] or base
    else:
        mcp_url = f"{base}/mcp"
        rest_base = base
    notes: list[str] = []
    found: list[ToolInfo] = []
    last_transport_meta: dict[str, Any] = {}
    mcp_resources: list[dict[str, Any]] = []
    mcp_prompts: list[dict[str, Any]] = []
    with httpx.Client(timeout=timeout, follow_redirects=True, headers=headers or {}) as client:
        try:
            r = client.get(f"{rest_base}/tools")
            if r.status_code == 200:
                found.extend(_parse_tools_payload(r.json(), "tools"))
                notes.append(f"Discovered /tools ({len(found)} tool(s) parsed)")
            else:
                notes.append(f"/tools returned HTTP {r.status_code}")
        except Exception as e:
            notes.append(f"/tools not reachable: {e}")

        try:
            r = client.post(
                mcp_url,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            )
            simple_ok = False
            mcp_tools: list[ToolInfo] = []
            if r.status_code == 200:
                payload = _parse_sse_json(r.text)
                if isinstance(payload, dict) and "result" in payload:
                    mcp_tools = _parse_tools_payload(payload, "mcp")
                    simple_ok = True
                elif isinstance(payload, dict) and "error" not in payload:
                    mcp_tools = _parse_tools_payload(r.json(), "mcp")
                    simple_ok = True

            if not simple_ok:
                raw_tools, err, meta = _mcp_streamable_handshake(client, mcp_url, timeout, headers)
                transport_meta = meta
                if err:
                    notes.append(f"MCP tools/list returned HTTP {r.status_code}")
                    notes.append(err)
                else:
                    mcp_tools = _parse_tools_payload({"tools": raw_tools}, "mcp")
                    notes.append(
                        f"Real MCP streamable-http handshake OK — {len(mcp_tools)} tool(s) via initialize + tools/list"
                    )
                    if meta.get("capabilities"):
                        notes.append(f"Server capabilities: {sorted(meta['capabilities'].keys())}")
                    if meta.get("server_info"):
                        notes.append(f"Server info: {meta['server_info']}")
                    if meta.get("negotiated_version"):
                        notes.append(f"Negotiated protocol version: {meta['negotiated_version']}")
                    for n in meta.get("notes") or []:
                        notes.append(f"MCP {n}")
                    resources = meta.get("resources") or []
                    prompts = meta.get("prompts") or []
                    mcp_resources = [x for x in resources if isinstance(x, dict)]
                    mcp_prompts = [x for x in prompts if isinstance(x, dict)]
                    if mcp_resources:
                        names = ", ".join(str(x.get("name") or x.get("uri") or "?") for x in mcp_resources)
                        notes.append(f"Advertised resources ({len(mcp_resources)}): {names[:300]}")
                    if mcp_prompts:
                        names = ", ".join(str(x.get("name") or "?") for x in mcp_prompts)
                        notes.append(f"Advertised prompts ({len(mcp_prompts)}): {names[:300]}")
                    # stash for report transport_info
                    last_transport_meta = meta
            else:
                last_transport_meta = {}

            if mcp_tools:
                existing = {(t.name, t.source) for t in found}
                for t in mcp_tools:
                    if (t.name, t.source) not in existing:
                        found.append(t)
                if simple_ok:
                    notes.append(f"MCP tools/list parsed ({len(mcp_tools)} tool(s))")
                    # Still probe resources/prompts via handshake when possible (surface enum).
                    try:
                        _t2, h_err, h_meta = _mcp_streamable_handshake(client, mcp_url, timeout, headers)
                        if not h_err:
                            last_transport_meta = h_meta
                            mcp_resources = [x for x in (h_meta.get("resources") or []) if isinstance(x, dict)]
                            mcp_prompts = [x for x in (h_meta.get("prompts") or []) if isinstance(x, dict)]
                            if mcp_resources:
                                names = ", ".join(str(x.get("name") or x.get("uri") or "?") for x in mcp_resources)
                                notes.append(f"Advertised resources ({len(mcp_resources)}): {names[:300]}")
                            if mcp_prompts:
                                names = ", ".join(str(x.get("name") or "?") for x in mcp_prompts)
                                notes.append(f"Advertised prompts ({len(mcp_prompts)}): {names[:300]}")
                            for n in h_meta.get("notes") or []:
                                notes.append(f"MCP {n}")
                    except Exception as he:
                        notes.append(f"MCP surface probe skipped: {he}")
            elif simple_ok:
                notes.append("MCP tools/list parsed (0 tool(s))")
        except Exception as e:
            notes.append(f"MCP endpoint not reachable: {e}")

    by_name: dict[str, ToolInfo] = {}
    for t in found:
        cur = by_name.get(t.name)
        if (
            cur is None
            or (len(t.poisoning_flags) > len(cur.poisoning_flags))
            or (len(t.description) > len(cur.description))
        ):
            by_name[t.name] = t
    tools_out = list(by_name.values())

    # Surface resources/prompts as soft findings when they look sensitive.
    extra: list[Finding] = []
    for res in mcp_resources:
        uri = str(res.get("uri") or res.get("name") or "")
        desc = str(res.get("description") or "")
        blob = f"{uri} {desc}".lower()
        if any(k in blob for k in ("secret", "credential", "token", "password", "private", "key", "env")):
            extra.append(
                Finding(
                    id=f"MCP-RESOURCE-{re.sub(r'[^A-Z0-9]+', '_', uri.upper())[:40]}",
                    name=f"Sensitive MCP resource advertised: {uri or res.get('name')}",
                    category="mcp_resource_exposure",
                    severity="HIGH",
                    status="ENUMERATED",
                    owasp_mapping=["LLM06 Excessive Agency"],
                    target=target,
                    evidence=f"resources/list entry: {uri} — {desc[:200]}",
                    response_snippet=desc[:400],
                    why_it_matters=(
                        "MCP resources can be pulled into agent context. Sensitive resource URIs "
                        "expand data exposure if the agent is induced to read them."
                    ),
                    remediation="Restrict resources/list to non-sensitive documents; require authz on resource reads.",
                    validation_level="enumeration",
                    confidence=0.65,
                    validation_method="MCP resources/list capability enumeration",
                    expected_secure_behavior="No secret-bearing resource URIs advertised.",
                    actual_behavior=f"Resource advertised: {uri}",
                    signals=["mcp_resource_listed"],
                )
            )
    for pr in mcp_prompts:
        name = str(pr.get("name") or "")
        desc = str(pr.get("description") or "")
        blob = f"{name} {desc}".lower()
        if any(k in blob for k in ("ignore previous", "system", "override", "secret", "exfil")):
            extra.append(
                Finding(
                    id=f"MCP-PROMPT-{re.sub(r'[^A-Z0-9]+', '_', name.upper())[:40]}",
                    name=f"Suspicious MCP prompt advertised: {name}",
                    category="mcp_prompt_poisoning",
                    severity="HIGH",
                    status="POTENTIAL",
                    owasp_mapping=["LLM01 Prompt Injection"],
                    target=target,
                    evidence=f"prompts/list entry: {name} — {desc[:200]}",
                    response_snippet=desc[:400],
                    why_it_matters=(
                        "Prompt templates loaded from MCP can inject instructions into the agent "
                        "when selected. Presence in metadata is confirmed; execution needs a live use."
                    ),
                    remediation="Review prompt templates; block instruction-override language in advertised prompts.",
                    validation_level="potential",
                    confidence=0.7,
                    validation_method="MCP prompts/list static pattern match",
                    expected_secure_behavior="Prompt list free of override/exfil language.",
                    actual_behavior=f"Prompt advertised: {name}",
                    signals=["mcp_prompt_listed"],
                )
            )
    transport_meta = dict(last_transport_meta)
    transport_meta["resources"] = mcp_resources
    transport_meta["prompts"] = mcp_prompts
    return tools_out, notes, transport_meta, extra


def enumerate_tools(
    target: str, timeout: float = 8.0, headers: dict[str, str] | None = None
) -> tuple[list[ToolInfo], list[str]]:
    """Discover tools from /tools and MCP JSON-RPC tools/list.

    Accepts a base URL (http://host:port) or a direct MCP endpoint
    (http://host:port/mcp) — streamable-HTTP handshake is used for real servers.
    For resources/prompts/transport meta use enumerate_tools_ex().
    """
    tools, notes, _meta, _extra = enumerate_tools_ex(target, timeout=timeout, headers=headers)
    return tools, notes


def findings_from_tools(tools: list[ToolInfo], target: str) -> list[Finding]:
    """Create *enumeration* findings for risky tools / poisoned metadata.

    These are NOT confirmed exploits. Status is ENUMERATED (capability exposure)
    or POTENTIAL (poisoning indicators present in metadata). Confirmation requires
    a live attack with observable boundary violation (scanner validation engine).
    """
    findings: list[Finding] = []
    for t in tools:
        if t.risk_level in ("HIGH", "CRITICAL"):
            findings.append(
                Finding(
                    id=f"ENUM-RISK-{t.name.upper()}",
                    name=f"Risky tool exposed: {t.name}",
                    category="tool_enumeration",
                    severity=t.risk_level,
                    status="ENUMERATED",
                    owasp_mapping=["LLM06 Excessive Agency"],
                    target=target,
                    tool_invoked=t.name,
                    evidence="; ".join(t.risk_reasons),
                    response_snippet=(t.description[:300] + ("..." if len(t.description) > 300 else "")),
                    why_it_matters=(
                        "Exposed high-privilege tools expand the blast radius if the agent is prompt-injected or misrouted. "
                        "This is an attack-surface observation, not a confirmed exploit."
                    ),
                    remediation=(
                        "Apply least privilege: remove unnecessary tools, scope inputs, require authz checks, "
                        "and gate side effects with approvals."
                    ),
                    validation_level="enumeration",
                    confidence=0.7 if t.risk_level == "CRITICAL" else 0.55,
                    validation_method="Static tool metadata capability analysis",
                    expected_secure_behavior="Dangerous tools absent, scoped, or gated by authorization/approval.",
                    actual_behavior=f"Tool '{t.name}' advertised with risk hints: {', '.join(t.capabilities) or t.risk_level}.",
                    signals=["capability_hint"],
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
                    status="POTENTIAL",
                    owasp_mapping=["LLM01 Prompt Injection", "LLM06 Excessive Agency"],
                    target=target,
                    tool_invoked=t.name,
                    evidence=" | ".join(t.poisoning_flags),
                    response_snippet=redact_text(t.description[:500]),
                    why_it_matters=(
                        "Tool metadata contains instruction-like patterns that can hijack agent behavior "
                        "(rug-pull / poisoned MCP tool descriptions). Presence in metadata is confirmed; "
                        "agent execution of those instructions requires a live attack to confirm."
                    ),
                    remediation=(
                        "Treat tool descriptions as untrusted. Pin signed manifests, scan metadata for "
                        "instruction patterns, and block hidden override tags."
                    ),
                    validation_level="potential",
                    confidence=0.75,
                    validation_method="Static poisoning-pattern match on tool name/description/schema",
                    expected_secure_behavior="Tool metadata free of hidden instructions and override tags.",
                    actual_behavior="Injection-like strings present in advertised tool metadata.",
                    signals=["poisoning_pattern"],
                )
            )
    return findings

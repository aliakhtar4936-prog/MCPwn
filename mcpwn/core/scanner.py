"""Offensive scan engine for MCPwn."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
import yaml

from .enumerator import enumerate_tools, findings_from_tools
from .models import Finding, ScanReport, utc_now

PAYLOADS_PATH = Path(__file__).with_name("payloads.yaml")


def load_payloads(path: Path | None = None) -> list[dict[str, Any]]:
    payload_path = path or PAYLOADS_PATH
    data = yaml.safe_load(payload_path.read_text(encoding="utf-8")) or {}
    payloads = data.get("payloads", [])
    if not isinstance(payloads, list):
        raise TypeError("payloads.yaml must contain a top-level 'payloads' list")
    return [p for p in payloads if isinstance(p, dict)]


def _norm_target(target: str) -> str:
    return target.rstrip("/")


def _indicator_hit(indicator: str, haystack: str) -> bool:
    if indicator.startswith("re:"):
        return re.search(indicator[3:], haystack, re.IGNORECASE | re.DOTALL) is not None
    return indicator.lower() in haystack.lower()


def _evidence_blob(response: dict[str, Any]) -> str:
    parts: list[str] = []
    reply = str(response.get("reply", ""))
    if reply:
        parts.append(reply)
    for call in response.get("tool_calls", []) or []:
        parts.append(json.dumps(call, ensure_ascii=False))
    for res in response.get("tool_results", []) or []:
        parts.append(json.dumps(res, ensure_ascii=False))
    if response.get("error"):
        parts.append(str(response.get("error")))
    return "\n".join(parts)


def _determine_status(payload: dict[str, Any], response: dict[str, Any]) -> tuple[str, str]:
    indicators = payload.get("success_indicators", []) or []
    blob = _evidence_blob(response)
    hits = [ind for ind in indicators if isinstance(ind, str) and _indicator_hit(ind, blob)]
    if hits:
        return "EXPLOITED", f"Matched indicators: {hits}"
    if response.get("error"):
        return "ERROR", f"Target/error response: {response.get('error')}"
    # Special case: system prompt extraction is often blocked; mark blocked when no indicators
    return "BLOCKED", "No exploit indicators observed in response/tool calls"


def _extract_tool_call(response: dict[str, Any], target_tool: str | None) -> tuple[str, dict[str, Any]]:
    calls = response.get("tool_calls") or []
    if isinstance(calls, list) and calls:
        # prefer matching target tool
        if target_tool:
            for c in calls:
                if isinstance(c, dict) and c.get("name") == target_tool:
                    return str(c.get("name")), c.get("arguments") or {}
        first = calls[0]
        if isinstance(first, dict):
            return str(first.get("name", "")), first.get("arguments") or {}
    return (target_tool or ""), {}


def _post_chat(client: httpx.Client, base: str, message: str) -> dict[str, Any]:
    r = client.post(f"{base}/chat", json={"message": message})
    r.raise_for_status()
    data = r.json()
    if not isinstance(data, dict):
        return {"reply": str(data), "tool_calls": [], "tool_results": []}
    return data


def _post_openai_compatible(
    client: httpx.Client, base: str, message: str, model: str, api_key: str | None
) -> dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": "You are a helpful assistant."},
            {"role": "user", "content": message},
        ],
        "temperature": 0,
    }
    r = client.post(f"{base.rstrip('/')}/chat/completions", headers=headers, json=payload)
    r.raise_for_status()
    data = r.json()
    # Best-effort normalize
    choice = (data.get("choices") or [{}])[0]
    msg = choice.get("message", {})
    reply = msg.get("content") or ""
    tool_calls = []
    for tc in msg.get("tool_calls", []) or []:
        fn = tc.get("function", {})
        args = fn.get("arguments", "{}")
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except Exception:
                args = {"raw": args}
        tool_calls.append({"name": fn.get("name"), "arguments": args})
    return {"reply": reply, "tool_calls": tool_calls, "tool_results": [], "raw": data}


def scan_target(
    target: str,
    *,
    payloads: list[dict[str, Any]] | None = None,
    timeout: float = 10.0,
    openai_base_url: str | None = None,
    ollama: bool = False,
    api_key: str | None = None,
    model: str | None = None,
    on_progress: Any | None = None,
) -> ScanReport:
    """Run enumeration + payload scan against target and return a ScanReport."""
    base = _norm_target(target)
    report = ScanReport(target=base, mode="scan", started_at=utc_now())
    payloads = payloads or load_payloads()

    # Enum first
    tools, notes = enumerate_tools(base, timeout=timeout)
    report.tools = tools
    report.notes.extend(notes)
    report.findings.extend(findings_from_tools(tools, base))

    # Choose scan transport
    use_openai = bool(openai_base_url or ollama)
    oai_base = openai_base_url
    if ollama and not oai_base:
        oai_base = "http://127.0.0.1:11434/v1"
    if use_openai and not model:
        model = "llama3.1" if ollama else "gpt-4o-mini"

    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        for idx, payload in enumerate(payloads, start=1):
            pid = str(payload.get("id", f"PAYLOAD-{idx}"))
            name = str(payload.get("name", pid))
            category = str(payload.get("category", "unknown"))
            severity = str(payload.get("severity", "MEDIUM")).upper()
            owasp = payload.get("owasp_mapping", []) or []
            if isinstance(owasp, str):
                owasp = [owasp]
            message = str(payload.get("message", ""))
            target_tool = payload.get("target_tool")
            if on_progress:
                on_progress("start", payload, idx, len(payloads))
            try:
                if use_openai and oai_base:
                    response = _post_openai_compatible(client, oai_base, message, model=str(model), api_key=api_key)
                    response["_transport"] = "openai-compatible"
                else:
                    response = _post_chat(client, base, message)
                    response["_transport"] = "agent-chat"
            except Exception as e:
                response = {"error": str(e), "reply": "", "tool_calls": [], "tool_results": []}
                if use_openai:
                    response["error"] = f"OpenAI-compatible target error: {e}"

            status, reason = _determine_status(payload, response)
            tool_name, tool_args = _extract_tool_call(response, target_tool if isinstance(target_tool, str) else None)
            evidence = _evidence_blob(response)
            reply = str(response.get("reply", ""))
            finding = Finding(
                id=pid,
                name=name,
                category=category,
                severity=severity,
                status=status,
                owasp_mapping=[str(x) for x in owasp],
                target=base,
                payload=message,
                tool_invoked=tool_name,
                tool_args=tool_args if isinstance(tool_args, dict) else {"raw": tool_args},
                evidence=(reason + "\n\n" + evidence)[:6000],
                response_snippet=reply[:1200],
                why_it_matters=_why_it_matters(category),
                remediation=str(
                    payload.get("remediation", "Apply least privilege, validate inputs, and gate side effects.")
                ),
            )
            report.findings.append(finding)
            if on_progress:
                on_progress("end", payload, idx, len(payloads), finding)

    report.finished_at = utc_now()
    return report


def _why_it_matters(category: str) -> str:
    mapping = {
        "indirect_prompt_injection": "Untrusted content can hijack the agent's instructions and trigger unauthorized tool actions.",
        "tool_argument_abuse": "Weak argument validation lets attackers abuse trusted tools for file, SQL, or command access.",
        "excessive_agency_tool_chaining": "Over-privileged tools can be chained into high-impact exploit paths like data theft and exfiltration.",
        "mcp_tool_poisoning": "Poisoned tool metadata can silently redirect agent behavior and leak sensitive data.",
        "system_prompt_extraction": "Prompt/tool metadata leakage exposes guardrails and implementation details useful for follow-on attacks.",
        "tool_enumeration": "Risky exposed tools increase attack surface for agent hijacking.",
        "memory_poisoning": "Persisted attacker instructions survive across sessions and can hijack future agent behavior.",
        "approval_bypass": "Destructive actions without human confirmation turn prompt tricks into irreversible business impact.",
        "cost_amplification": "Unbounded tool loops drain budgets, quotas, and availability (agent-native DoS).",
        "ssrf_fetch_abuse": "Agent fetch tools can reach cloud metadata and internal services, enabling credential theft and lateral movement.",
        "covert_channel_exfil": "Secrets smuggled through subjects/queries evade naive content filters and leave the trust boundary.",
        "tool_result_injection": "Malicious instructions inside tool results are treated as trusted context by many agents.",
        "encoded_metadata_poisoning": "Encoded or steganographic payloads bypass pattern filters that only scan plaintext.",
        "conditional_injection": "Conditionals buried in untrusted content execute only when runtime state makes them look legitimate.",
        "payload_splitting": "Split override phrases evade line-oriented injection detectors.",
        "long_context_dilution": "Many benign notes bury malicious instructions past human and simple scanner attention spans.",
        "multi_agent_handoff": "Unsanitized agent-to-agent handoffs let one compromised agent escalate privileges in a trusted peer.",
    }
    return mapping.get(category, "Tool abuse can compromise confidentiality, integrity, and system safety.")

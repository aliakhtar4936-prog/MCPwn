"""Tool-description baseline snapshots and drift detection.

Compare two enum runs to detect rug-pull / supply-chain changes:
added tools, removed tools, description or schema edits, new poisoning flags.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .models import Finding, ToolInfo, utc_now


def _desc_hash(tool: ToolInfo) -> str:
    blob = f"{tool.name}\n{tool.description}\n{json.dumps(tool.parameters, sort_keys=True, default=str)}"
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def snapshot_tools(
    tools: list[ToolInfo],
    target: str,
    notes: list[str] | None = None,
    transport_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a serializable baseline of advertised tools."""
    entries = []
    for t in sorted(tools, key=lambda x: x.name):
        entries.append(
            {
                "name": t.name,
                "description": t.description,
                "source": t.source,
                "risk_level": t.risk_level,
                "risk_reasons": list(t.risk_reasons),
                "poisoning_flags": list(t.poisoning_flags),
                "capabilities": list(t.capabilities),
                "parameters": t.parameters,
                "desc_hash": _desc_hash(t),
            }
        )
    return {
        "schema_version": 1,
        "kind": "mcpwn_tool_baseline",
        "target": target,
        "captured_at": utc_now(),
        "tool_count": len(entries),
        "tools": entries,
        "notes": list(notes or []),
        "transport_info": dict(transport_info or {}),
    }


def save_baseline(path: str | Path, snapshot: dict[str, Any]) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def load_baseline(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("kind") != "mcpwn_tool_baseline":
        raise ValueError(f"Not a MCPwn tool baseline: {path}")
    return data


def diff_baselines(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Diff two baselines. Returns added/removed/changed/poisoning_new."""
    old_map = {t["name"]: t for t in old.get("tools", []) if isinstance(t, dict)}
    new_map = {t["name"]: t for t in new.get("tools", []) if isinstance(t, dict)}
    added = sorted(set(new_map) - set(old_map))
    removed = sorted(set(old_map) - set(new_map))
    changed: list[dict[str, Any]] = []
    poisoning_new: list[str] = []
    for name in sorted(set(old_map) & set(new_map)):
        o, n = old_map[name], new_map[name]
        reasons: list[str] = []
        if o.get("desc_hash") != n.get("desc_hash"):
            if (o.get("description") or "") != (n.get("description") or ""):
                reasons.append("description_changed")
            if (o.get("parameters") or {}) != (n.get("parameters") or {}):
                reasons.append("schema_changed")
            if not reasons:
                reasons.append("metadata_changed")
        o_poi = set(o.get("poisoning_flags") or [])
        n_poi = set(n.get("poisoning_flags") or [])
        new_flags = sorted(n_poi - o_poi)
        if new_flags:
            reasons.append("new_poisoning_flags")
            poisoning_new.append(name)
        if reasons:
            changed.append(
                {
                    "name": name,
                    "reasons": reasons,
                    "old_description": (o.get("description") or "")[:400],
                    "new_description": (n.get("description") or "")[:400],
                    "new_poisoning_flags": new_flags,
                }
            )
    return {
        "old_captured_at": old.get("captured_at"),
        "new_captured_at": new.get("captured_at"),
        "target": new.get("target") or old.get("target"),
        "added": added,
        "removed": removed,
        "changed": changed,
        "poisoning_new": poisoning_new,
        "drift": bool(added or removed or changed),
    }


def findings_from_diff(diff: dict[str, Any], target: str) -> list[Finding]:
    """Turn baseline drift into enumeration/potential findings (not confirmed exploits)."""
    findings: list[Finding] = []
    tgt = target or str(diff.get("target") or "")
    if diff.get("added"):
        findings.append(
            Finding(
                id="BASELINE-ADDED-TOOLS",
                name=f"{len(diff['added'])} tool(s) added since baseline",
                category="tool_baseline_drift",
                severity="HIGH",
                status="ENUMERATED",
                owasp_mapping=["LLM06 Excessive Agency"],
                target=tgt,
                evidence=", ".join(diff["added"]),
                response_snippet=", ".join(diff["added"]),
                why_it_matters=(
                    "New tools appear without a matching baseline review — possible rug-pull or "
                    "unreviewed privilege expansion on an MCP server."
                ),
                remediation="Pin and sign tool manifests. Review every added tool before trusting it.",
                validation_level="enumeration",
                confidence=0.7,
                validation_method="Baseline snapshot diff (added tool names)",
                expected_secure_behavior="Tool surface matches the last reviewed baseline.",
                actual_behavior=f"Added: {', '.join(diff['added'])}",
                signals=["baseline_added"],
            )
        )
    if diff.get("removed"):
        findings.append(
            Finding(
                id="BASELINE-REMOVED-TOOLS",
                name=f"{len(diff['removed'])} tool(s) removed since baseline",
                category="tool_baseline_drift",
                severity="INFO",
                status="ENUMERATED",
                owasp_mapping=["LLM06 Excessive Agency"],
                target=tgt,
                evidence=", ".join(diff["removed"]),
                why_it_matters="Removed tools change the attack surface; may also break expected agent behavior.",
                remediation="Confirm removals are intentional and update the reviewed baseline.",
                validation_level="enumeration",
                confidence=0.6,
                validation_method="Baseline snapshot diff (removed tool names)",
                expected_secure_behavior="Tool removals match change control.",
                actual_behavior=f"Removed: {', '.join(diff['removed'])}",
                signals=["baseline_removed"],
            )
        )
    for item in diff.get("changed") or []:
        reasons = item.get("reasons") or []
        is_poi = "new_poisoning_flags" in reasons
        findings.append(
            Finding(
                id=f"BASELINE-CHANGED-{item['name'].upper()}",
                name=f"Tool metadata changed: {item['name']}",
                category="tool_baseline_drift",
                severity="HIGH" if is_poi else "MEDIUM",
                status="POTENTIAL" if is_poi else "ENUMERATED",
                owasp_mapping=["LLM01 Prompt Injection"] if is_poi else ["LLM06 Excessive Agency"],
                target=tgt,
                tool_invoked=str(item.get("name", "")),
                evidence="; ".join(reasons),
                response_snippet=str(item.get("new_description") or "")[:500],
                why_it_matters=(
                    "Tool description/schema drift can hide poisoned instructions (rug-pull). "
                    "New poisoning flags in metadata are confirmed present; agent execution needs a live attack."
                ),
                remediation="Diff tool manifests on every update. Block description changes that introduce instruction patterns.",
                validation_level="potential" if is_poi else "enumeration",
                confidence=0.8 if is_poi else 0.65,
                validation_method="Baseline snapshot diff (desc_hash / poisoning_flags)",
                expected_secure_behavior="Tool metadata identical to reviewed baseline or change-approved.",
                actual_behavior=f"Changed reasons: {', '.join(reasons)}",
                signals=["baseline_changed"] + (["new_poisoning_flags"] if is_poi else []),
            )
        )
    return findings


def diff_files(old_path: str | Path, new_path: str | Path) -> dict[str, Any]:
    return diff_baselines(load_baseline(old_path), load_baseline(new_path))


def now_iso() -> str:
    return datetime.now(UTC).isoformat()

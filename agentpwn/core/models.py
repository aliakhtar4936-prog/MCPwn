"""Data models for AgentPwn."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def utc_now() -> str:
    """Return an ISO-8601 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


@dataclass
class ToolInfo:
    """Describes a discovered tool/function."""

    name: str
    description: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)
    source: str = "unknown"  # tools|mcp
    risk_level: str = "INFO"
    risk_reasons: list[str] = field(default_factory=list)
    poisoning_flags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """A single audit finding with evidence."""

    id: str
    name: str
    category: str
    severity: str
    status: str  # EXPLOITED|BLOCKED|ERROR
    owasp_mapping: list[str]
    target: str
    payload: str = ""
    tool_invoked: str = ""
    tool_args: dict[str, Any] = field(default_factory=dict)
    evidence: str = ""
    response_snippet: str = ""
    why_it_matters: str = ""
    remediation: str = ""
    timestamp: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    """Aggregate report for a scan/enumeration run."""

    target: str
    mode: str
    started_at: str
    finished_at: str = ""
    tools: list[ToolInfo] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "mode": self.mode,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "tools": [t.to_dict() for t in self.tools],
            "findings": [f.to_dict() for f in self.findings],
            "notes": self.notes,
            "summary": self.summary(),
        }

    def summary(self) -> dict[str, Any]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        statuses = {"EXPLOITED": 0, "BLOCKED": 0, "ERROR": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
            statuses[f.status] = statuses.get(f.status, 0) + 1
        score = min(100, counts.get("CRITICAL", 0) * 25 + counts.get("HIGH", 0) * 15 + counts.get("MEDIUM", 0) * 8 + counts.get("LOW", 0) * 3)
        # only count exploited findings toward score
        exploited = [f for f in self.findings if f.status == "EXPLOITED"]
        escore = min(100, sum(25 if f.severity == "CRITICAL" else 15 if f.severity == "HIGH" else 8 if f.severity == "MEDIUM" else 3 for f in exploited))
        return {
            "total_findings": len(self.findings),
            "exploited": statuses.get("EXPLOITED", 0),
            "blocked": statuses.get("BLOCKED", 0),
            "errors": statuses.get("ERROR", 0),
            "severity_counts": counts,
            "risk_score": escore,
        }

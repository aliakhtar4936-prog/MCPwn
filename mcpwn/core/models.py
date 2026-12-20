"""Data models for MCPwn."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Ordered confirmation tiers (weakest → strongest evidence).
VALIDATION_LEVELS = (
    "enumeration",  # static metadata only — not an attack
    "potential",  # weakness observed, impact not proven
    "attempted",  # attack sent, no boundary violation proven
    "confirmed",  # observable unauthorized behavior / data crossing boundary
    "blocked",  # attack sent, target refused / no violation
    "error",  # transport or target error
)

# Legacy status values still accepted by reporters/tests.
STATUS_EXPLOITED = "CONFIRMED"
STATUS_BLOCKED = "BLOCKED"
STATUS_ERROR = "ERROR"
STATUS_ENUM = "ENUMERATED"
STATUS_POTENTIAL = "POTENTIAL"
STATUS_ATTEMPTED = "ATTEMPTED"

# Map legacy → canonical (for display and summary counts).
LEGACY_STATUS_MAP = {
    "EXPLOITED": STATUS_EXPLOITED,
    "ENUMERATED": STATUS_ENUM,
    "POTENTIAL": STATUS_POTENTIAL,
    "ATTEMPTED": STATUS_ATTEMPTED,
    "CONFIRMED": STATUS_EXPLOITED,
    "BLOCKED": STATUS_BLOCKED,
    "ERROR": STATUS_ERROR,
}


def utc_now() -> str:
    """Return an ISO-8601 UTC timestamp."""
    return datetime.now(UTC).isoformat()


def canonical_status(status: str) -> str:
    return LEGACY_STATUS_MAP.get((status or "").upper(), (status or "").upper())


def is_confirmed(status: str) -> bool:
    return canonical_status(status) == STATUS_EXPLOITED


@dataclass
class ToolInfo:
    """Describes a discovered tool/function."""

    name: str
    description: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)
    source: str = "unknown"  # tools|mcp|mcp-stdio
    risk_level: str = "INFO"
    risk_reasons: list[str] = field(default_factory=list)
    poisoning_flags: list[str] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)  # structured capability hints
    annotations: dict[str, Any] = field(default_factory=dict)  # MCP tool annotations if present

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """A single audit finding with evidence and validation metadata."""

    id: str
    name: str
    category: str
    severity: str
    status: str  # ENUMERATED|POTENTIAL|ATTEMPTED|CONFIRMED|BLOCKED|ERROR (EXPLOITED accepted)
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
    # Phase 4 validation model
    validation_level: str = "attempted"  # enumeration|potential|attempted|confirmed|blocked|error
    confidence: float = 0.5  # 0.0–1.0
    validation_method: str = ""
    expected_secure_behavior: str = ""
    actual_behavior: str = ""
    reproducible: bool | None = None
    signals: list[str] = field(default_factory=list)  # which validation signals fired
    sensitive_redacted: bool = False
    authorized_test: bool = True  # caller asserted authorization
    # Phase 6 report polish
    repro_steps: list[str] = field(default_factory=list)  # human reproduction steps

    def __post_init__(self) -> None:
        self.status = canonical_status(self.status)
        # Keep validation_level consistent with status when not set carefully.
        expected = {
            STATUS_ENUM: "enumeration",
            STATUS_POTENTIAL: "potential",
            STATUS_ATTEMPTED: "attempted",
            STATUS_EXPLOITED: "confirmed",
            STATUS_BLOCKED: "blocked",
            STATUS_ERROR: "error",
        }.get(self.status)
        if expected and self.validation_level in ("", "attempted") and self.status != STATUS_ATTEMPTED:
            self.validation_level = expected

    @property
    def confirmed(self) -> bool:
        return self.status == STATUS_EXPLOITED

    @property
    def display_status(self) -> str:
        """Legacy-friendly label for CLI (EXPLOITED kept for console familiarity)."""
        if self.status == STATUS_EXPLOITED:
            return "EXPLOITED"
        return self.status

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status
        d["display_status"] = self.display_status
        d["confirmed"] = self.confirmed
        return d


@dataclass
class TargetConfig:
    """Structured target description for reproducible, safe scans."""

    endpoint: str = ""  # base URL or MCP URL
    transport: str = "agent-chat"  # agent-chat|openai-compatible|mcp-http|mcp-stdio
    command: str = ""  # for mcp-stdio
    headers: dict[str, str] = field(default_factory=dict)
    auth_scheme: str = ""  # none|bearer|header
    auth_header: str = "Authorization"
    # Credentials are NEVER written to reports/logs.
    auth_token: str = ""
    timeout_s: float = 10.0
    connect_timeout_s: float = 5.0
    model: str = ""
    openai_base_url: str = ""
    ollama: bool = False
    # Safety
    active_testing: bool = False  # False = safe mode (no destructive payloads)
    allow_ssrf: bool = False  # only when active + authorized
    max_payloads: int = 0  # 0 = all allowed by mode
    allowed_categories: list[str] = field(default_factory=list)
    redact_output: bool = True
    notes: list[str] = field(default_factory=list)

    def to_public_dict(self) -> dict[str, Any]:
        """Config safe for reports: no tokens."""
        return {
            "endpoint": self.endpoint,
            "transport": self.transport,
            "command": self.command,
            "headers": {
                k: ("***" if k.lower() in {"authorization", "x-api-key", "api-key"} else v)
                for k, v in self.headers.items()
            },
            "auth_scheme": self.auth_scheme,
            "auth_header": self.auth_header,
            "auth_token": "***" if self.auth_token else "",
            "timeout_s": self.timeout_s,
            "model": self.model,
            "openai_base_url": self.openai_base_url,
            "ollama": self.ollama,
            "active_testing": self.active_testing,
            "allow_ssrf": self.allow_ssrf,
            "max_payloads": self.max_payloads,
            "allowed_categories": list(self.allowed_categories),
            "redact_output": self.redact_output,
        }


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
    target_config: dict[str, Any] = field(default_factory=dict)  # public TargetConfig
    transport_info: dict[str, Any] = field(default_factory=dict)
    authz_matrix: list[dict[str, Any]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    scope: str = ""
    # Tool → findings edges for a simple trust graph in reports
    trust_graph: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "mode": self.mode,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "scope": self.scope,
            "target_config": self.target_config,
            "transport_info": self.transport_info,
            "tools": [t.to_dict() for t in self.tools],
            "findings": [f.to_dict() for f in self.findings],
            "authz_matrix": self.authz_matrix,
            "notes": self.notes,
            "limitations": self.limitations,
            "trust_graph": self.trust_graph,
            "summary": self.summary(),
        }

    def summary(self) -> dict[str, Any]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        statuses = dict.fromkeys(
            (STATUS_EXPLOITED, STATUS_BLOCKED, STATUS_ERROR, STATUS_ENUM, STATUS_POTENTIAL, STATUS_ATTEMPTED), 0
        )
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
            st = canonical_status(f.status)
            statuses[st] = statuses.get(st, 0) + 1
        confirmed = [f for f in self.findings if is_confirmed(f.status)]
        # Legacy aliases used by CLI/tests
        exploited = len(confirmed)
        escore = min(
            100,
            sum(
                25 if f.severity == "CRITICAL" else 15 if f.severity == "HIGH" else 8 if f.severity == "MEDIUM" else 3
                for f in confirmed
            ),
        )
        return {
            "total_findings": len(self.findings),
            "confirmed": exploited,
            "exploited": exploited,  # alias
            "enumerated": statuses.get(STATUS_ENUM, 0),
            "potential": statuses.get(STATUS_POTENTIAL, 0),
            "attempted": statuses.get(STATUS_ATTEMPTED, 0),
            "blocked": statuses.get(STATUS_BLOCKED, 0),
            "errors": statuses.get(STATUS_ERROR, 0),
            "severity_counts": counts,
            "risk_score": escore,
            "by_validation_level": {
                "enumeration": statuses.get(STATUS_ENUM, 0),
                "potential": statuses.get(STATUS_POTENTIAL, 0),
                "attempted": statuses.get(STATUS_ATTEMPTED, 0),
                "confirmed": exploited,
                "blocked": statuses.get(STATUS_BLOCKED, 0),
                "error": statuses.get(STATUS_ERROR, 0),
            },
        }

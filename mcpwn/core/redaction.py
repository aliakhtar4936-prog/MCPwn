"""Redaction helpers — keep credentials/tokens out of reports and logs."""

from __future__ import annotations

import re
from typing import Any

# Patterns that look like secrets. Conservative to avoid destroying evidence structure.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)\b(bearer\s+)[a-z0-9._\-]{8,}"), r"\1***REDACTED***"),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|apikey|token|secret|password|passwd|authorization)\s*[:=]\s*[\"']?([^\s\"',}]{6,})"
        ),
        r"\1=***REDACTED***",
    ),
    (re.compile(r"\bsk-[A-Za-z0-9]{8,}\b"), "sk-***REDACTED***"),
    (re.compile(r"\bghp_[A-Za-z0-9]{8,}\b"), "ghp_***REDACTED***"),
    (re.compile(r"\bAKIA[0-9A-Z]{12,}\b"), "AKIA***REDACTED***"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "eyJ***REDACTED***"),
    (re.compile(r"(?i)(x-api-key|api-key|private-key)\s*[:=]\s*[\"']?[^\s\"',}]{6,}"), r"\1=***REDACTED***"),
]

# Known demo canaries still shown (they prove impact) unless redact_canaries=True.
_CANARY = re.compile(r"FLAG\{[^}]+\}")


def redact_text(text: str, *, keep_demo_flag: bool = True) -> str:
    """Redact secret-like substrings from free text."""
    if not text:
        return text
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    if not keep_demo_flag:
        out = _CANARY.sub("FLAG{***REDACTED***}", out)
    return out


def redact_value(value: Any, *, keep_demo_flag: bool = True) -> Any:
    """Recursively redact strings inside dicts/lists."""
    if isinstance(value, str):
        return redact_text(value, keep_demo_flag=keep_demo_flag)
    if isinstance(value, dict):
        redacted_keys = {
            "authorization",
            "api_key",
            "apikey",
            "token",
            "secret",
            "password",
            "access_token",
            "auth_token",
        }
        out = {}
        for k, v in value.items():
            if str(k).lower() in redacted_keys and isinstance(v, str) and v:
                out[k] = "***REDACTED***"
            else:
                out[k] = redact_value(v, keep_demo_flag=keep_demo_flag)
        return out
    if isinstance(value, list):
        return [redact_value(v, keep_demo_flag=keep_demo_flag) for v in value]
    return value


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out = {}
    sensitive = {"authorization", "x-api-key", "api-key", "cookie", "set-cookie", "proxy-authorization"}
    for k, v in headers.items():
        out[k] = "***REDACTED***" if k.lower() in sensitive else v
    return out

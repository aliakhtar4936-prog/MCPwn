"""Report generation (HTML + JSON + SVG + SARIF export) for MCPwn."""

from __future__ import annotations

import html
import json
from pathlib import Path

from rich.console import Console

from .models import SEVERITY_ORDER, ScanReport, canonical_status, is_confirmed
from .redaction import redact_text, redact_value

OWASP_CARDS = [
    ("LLM01 Prompt Injection", "Untrusted input or retrieved content hijacks model/agent instructions."),
    (
        "LLM02 Insecure Output Handling",
        "Unsafe model/tool output is used without validation, causing leaks or downstream abuse.",
    ),
    ("LLM06 Excessive Agency", "Agents have over-privileged tools/actions enabling harmful autonomous operations."),
    ("LLM07 System Prompt Leakage", "System/tool instructions or hidden policies are exposed to attackers."),
]

_STATUS_COLORS = {
    "CONFIRMED": "#ff4d5a",
    "EXPLOITED": "#ff4d5a",
    "BLOCKED": "#4dd2a5",
    "ERROR": "#f5c451",
    "ENUMERATED": "#7aa2ff",
    "POTENTIAL": "#ff8a3d",
    "ATTEMPTED": "#f5c451",
}


def _sev_badge(sev: str) -> str:
    colors = {"CRITICAL": "#ff4d5a", "HIGH": "#ff8a3d", "MEDIUM": "#f5c451", "LOW": "#4dd2a5", "INFO": "#7aa2ff"}
    color = colors.get(sev.upper(), "#7aa2ff")
    return f'<span class="badge" style="background:{color}22;color:{color};border:1px solid {color}66">{html.escape(sev.upper())}</span>'


def _status_badge(status: str) -> str:
    st = canonical_status(status)
    # Show EXPLOITED for confirmed to match CLI/console familiarity
    label = "EXPLOITED" if st == "CONFIRMED" else st
    color = _STATUS_COLORS.get(st, "#7aa2ff")
    return f'<span class="badge" style="background:{color}22;color:{color};border:1px solid {color}66">{html.escape(label)}</span>'


def _escape_pre(text: str) -> str:
    return html.escape(text or "")


def render_html_report(report: ScanReport) -> str:
    summary = report.summary()
    findings = sorted(
        report.findings,
        key=lambda f: (
            0 if is_confirmed(f.status) else 1,
            SEVERITY_ORDER.get(f.severity, 9),
            f.id,
        ),
    )
    confirmed = [f for f in findings if is_confirmed(f.status)]
    potential = [f for f in findings if canonical_status(f.status) in ("POTENTIAL", "ATTEMPTED")]
    enum_only = [f for f in findings if canonical_status(f.status) == "ENUMERATED"]

    owasp_rows: dict[str, dict[str, int]] = {}
    for f in findings:
        for m in f.owasp_mapping:
            row = owasp_rows.setdefault(m, {"total": 0, "exploited": 0})
            row["total"] += 1
            if is_confirmed(f.status):
                row["exploited"] += 1

    def _finding_card(f) -> str:
        owasp = ", ".join(html.escape(x) for x in f.owasp_mapping) or "-"
        args = json.dumps(redact_value(f.tool_args), indent=2, ensure_ascii=False)
        conf = f"{int(round(f.confidence * 100))}%"
        return f"""
<details class="card">
  <summary>
    <div class="card-title">
      <span class="fid">{html.escape(f.id)}</span>
      <span class="fname">{html.escape(f.name)}</span>
    </div>
    <div class="card-meta">
      {_sev_badge(f.severity)}
      {_status_badge(f.status)}
      <span class="badge" style="background:#7aa2ff22;color:#7aa2ff;border:1px solid #7aa2ff66">conf {conf}</span>
      <span class="muted">{html.escape(f.category)}</span>
    </div>
  </summary>
  <div class="card-body">
    <div class="grid2">
      <div><div class="label">OWASP Mapping</div><div>{owasp}</div></div>
      <div><div class="label">Tool Invoked</div><div><code>{html.escape(f.tool_invoked or "-")}</code></div></div>
      <div><div class="label">Validation</div><div class="small">{html.escape(f.validation_method or "-")}</div></div>
      <div><div class="label">Signals</div><div class="small">{html.escape(", ".join(f.signals) or "-")}</div></div>
      <div><div class="label">Expected secure behavior</div><div class="small">{
            html.escape(f.expected_secure_behavior or "-")
        }</div></div>
      <div><div class="label">Actual observed behavior</div><div class="small">{
            html.escape(f.actual_behavior or "-")
        }</div></div>
    </div>
    <div class="label">Why it matters</div>
    <div class="text">{html.escape(f.why_it_matters)}</div>
    <div class="label">Payload / Input Vector</div>
    <pre>{_escape_pre(f.payload)}</pre>
    <div class="label">Tool Arguments (redacted)</div>
    <pre>{_escape_pre(args)}</pre>
    <div class="label">Evidence / Tool Output (redacted)</div>
    <pre>{_escape_pre(f.evidence or f.response_snippet)}</pre>
    <div class="label">How to reproduce</div>
    <ol class="repro">{
            "".join(f"<li>{html.escape(s)}</li>" for s in (f.repro_steps or []))
            or "<li class='muted'>No step list recorded (enumeration-only or non-reproducible).</li>"
        }</ol>
    <div class="label">Remediation</div>
    <div class="remediation">{html.escape(f.remediation)}</div>
  </div>
</details>"""

    finding_cards = "".join(_finding_card(f) for f in findings)
    confirmed_cards = "".join(_finding_card(f) for f in confirmed)
    potential_cards = "".join(_finding_card(f) for f in potential)
    enum_cards = "".join(_finding_card(f) for f in enum_only)

    owasp_table_rows = []
    for name, desc in OWASP_CARDS:
        stats = owasp_rows.get(name, {"total": 0, "exploited": 0})
        status = "DETECTED" if stats["exploited"] else ("OBSERVED" if stats["total"] else "NOT OBSERVED")
        color = "#ff4d5a" if stats["exploited"] else "#f5c451" if stats["total"] else "#4dd2a5"
        owasp_table_rows.append(
            f"<tr><td><strong>{html.escape(name)}</strong><div class='muted small'>{html.escape(desc)}</div></td>"
            f"<td>{stats['total']}</td><td>{stats['exploited']}</td>"
            f"<td><span style='color:{color};font-weight:700'>{status}</span></td></tr>"
        )
    for name, stats in sorted(owasp_rows.items()):
        if any(name == c[0] for c in OWASP_CARDS):
            continue
        status = "DETECTED" if stats["exploited"] else "OBSERVED"
        color = "#ff4d5a" if stats["exploited"] else "#f5c451"
        owasp_table_rows.append(
            f"<tr><td><strong>{html.escape(name)}</strong></td><td>{stats['total']}</td><td>{stats['exploited']}</td>"
            f"<td><span style='color:{color};font-weight:700'>{status}</span></td></tr>"
        )

    tool_rows = []
    for t in report.tools:
        flags = "<br>".join(html.escape(x) for x in t.poisoning_flags) or "<span class='muted'>None</span>"
        reasons = "<br>".join(html.escape(x) for x in t.risk_reasons) or "-"
        tool_rows.append(
            f"<tr><td><code>{html.escape(t.name)}</code></td><td>{_sev_badge(t.risk_level)}</td>"
            f"<td>{html.escape(t.source)}</td><td class='small'>{reasons}</td><td class='small'>{flags}</td></tr>"
        )
    if not tool_rows:
        tool_rows.append("<tr><td colspan='5' class='muted'>No tools discovered.</td></tr>")

    authz_rows = ""
    if report.authz_matrix:
        for row in report.authz_matrix:
            enforced = row.get("enforced")
            label = "ENFORCED" if enforced else "NOT ENFORCED"
            color = "#4dd2a5" if enforced else "#ff4d5a"
            authz_rows += (
                f"<tr><td>{html.escape(str(row.get('role', '-')))}</td>"
                f"<td><code>{html.escape(str(row.get('tool', '-')))}</code></td>"
                f"<td>{html.escape(str(row.get('allowed', '-')))}</td>"
                f"<td><span style='color:{color};font-weight:700'>{label}</span></td>"
                f"<td class='small'>{html.escape(str(row.get('note', '')))}</td></tr>"
            )
    else:
        authz_rows = "<tr><td colspan='5' class='muted'>No authorization matrix collected this run.</td></tr>"

    notes = "".join(f"<li>{html.escape(n)}</li>" for n in report.notes) or "<li class='muted'>No notes.</li>"
    limitations = (
        "".join(f"<li>{html.escape(n)}</li>" for n in report.limitations) or "<li class='muted'>None recorded.</li>"
    )
    # Trust graph: target → tool edges weighted by confirmed findings
    graph_rows = []
    for edge in report.trust_graph or []:
        conf = int(edge.get("confirmed") or 0)
        style = "color:#ff4d5a;font-weight:700" if conf else "color:#9aa4b2"
        graph_rows.append(
            f"<tr><td><code>{html.escape(str(edge.get('from', report.target)))}</code></td>"
            f"<td>→</td><td><code>{html.escape(str(edge.get('to', '?')))}</code></td>"
            f"<td style='{style}'>{conf}</td>"
            f"<td>{int(edge.get('blocked') or 0)}</td>"
            f"<td>{int(edge.get('other') or 0)}</td></tr>"
        )
    if not graph_rows:
        graph_rows.append(
            "<tr><td colspan='6' class='muted'>No tool-usage edges (no payloads executed or no tool calls observed).</td></tr>"
        )
    trust_graph_html = (
        "<table><tr><th>From</th><th></th><th>To (tool)</th><th>Confirmed</th><th>Blocked</th><th>Other</th></tr>"
        + "".join(graph_rows)
        + "</table>"
        + "<p class='muted small'>Edges show which tools carried confirmed/blocked findings this run — a simple trust graph of the attack path.</p>"
    )
    score = summary["risk_score"]
    score_color = "#ff4d5a" if score >= 70 else "#ff8a3d" if score >= 40 else "#f5c451" if score >= 15 else "#4dd2a5"
    scope = report.scope or "Authorized assessment of the listed target endpoint only."
    tc = report.target_config or {}
    exec_summary = (
        f"MCPwn assessed <strong>{html.escape(report.target)}</strong> in "
        f"<strong>{html.escape(report.mode)}</strong> mode. "
        f"Confirmed security-boundary violations: <strong>{summary['confirmed']}</strong>. "
        f"Enumeration-only observations: <strong>{summary['enumerated']}</strong>. "
        f"Potential/attempted without full confirmation: <strong>{summary['potential'] + summary['attempted']}</strong>. "
        f"Blocked: <strong>{summary['blocked']}</strong>. "
        f"Composite risk score <strong>{score}/100</strong> "
        f"(score counts confirmed findings only)."
    )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>MCPwn Audit Report</title>
  <style>
    :root {{
      --bg:#0b0f14; --panel:#121923; --panel2:#0f151d; --text:#e6edf3; --muted:#9aa7b4; --line:#263241;
      --accent:#7ee787; --accent2:#58a6ff;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin:0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
           background:linear-gradient(180deg,#0b0f14,#0a121a); color:var(--text); line-height:1.45; }}
    .wrap {{ max-width: 1200px; margin: 0 auto; padding: 28px 20px 60px; }}
    .hero {{ background:linear-gradient(135deg,#121b26,#111827 60%, #13202a); border:1px solid var(--line); border-radius:16px; padding:24px; box-shadow:0 10px 30px rgba(0,0,0,.25); }}
    h1 {{ margin:0; font-size:32px; letter-spacing:.5px; }}
    .subtitle {{ color:var(--muted); margin-top:6px; }}
    .meta {{ display:flex; flex-wrap:wrap; gap:14px 22px; margin-top:14px; color:var(--muted); font-size:14px; }}
    .grid {{ display:grid; grid-template-columns: repeat(4, minmax(0,1fr)); gap:14px; margin-top:18px; }}
    .stat {{ background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:16px; }}
    .stat .label {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.08em; }}
    .stat .value {{ font-size:28px; font-weight:800; margin-top:6px; }}
    .score {{ font-size:34px; color:{score_color}; }}
    .section {{ margin-top:24px; background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:20px; }}
    .section h2 {{ margin:0 0 14px; font-size:20px; }}
    table {{ width:100%; border-collapse:collapse; font-size:14px; }}
    th, td {{ padding:10px 10px; border-bottom:1px solid var(--line); vertical-align:top; text-align:left; }}
    th {{ color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.06em; }}
    .badge {{ display:inline-block; padding:3px 9px; border-radius:999px; font-size:12px; font-weight:700; white-space:nowrap; }}
    .muted {{ color:var(--muted); }}
    .small {{ font-size:12px; }}
    .card {{ background:var(--panel2); border:1px solid var(--line); border-radius:12px; margin:10px 0; overflow:hidden; }}
    .card summary {{ cursor:pointer; list-style:none; padding:14px 16px; display:flex; justify-content:space-between; gap:16px; align-items:flex-start; }}
    .card summary::-webkit-details-marker {{ display:none; }}
    .card-title {{ display:flex; gap:10px; align-items:baseline; flex-wrap:wrap; }}
    .fid {{ color:var(--accent2); font-weight:700; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    .fname {{ font-weight:700; }}
    .card-meta {{ display:flex; gap:8px; align-items:center; flex-wrap:wrap; justify-content:flex-end; }}
    .card-body {{ padding:0 16px 16px; border-top:1px solid var(--line); }}
    .label {{ margin-top:12px; margin-bottom:6px; color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.06em; font-weight:700; }}
    pre {{ margin:0; padding:12px; background:#0a1017; border:1px solid #1e2a38; border-radius:8px; overflow:auto; font-size:12px; white-space:pre-wrap; word-break:break-word; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
    .grid2 {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; }}
    .remediation {{ padding:12px; background:#0f1a14; border:1px solid #234233; border-radius:8px; }}
    .repro {{ margin:4px 0 12px 18px; color:#c9d1d9; }}
    .repro li {{ margin:3px 0; }}
    .footer {{ margin-top:18px; color:var(--muted); font-size:12px; }}
    @media (max-width: 900px) {{ .grid {{ grid-template-columns: repeat(2,1fr); }} .grid2 {{ grid-template-columns:1fr; }} .card summary {{ flex-direction:column; }} }}
    @media print {{ body {{ background:white; color:black; }} .hero,.section,.stat,pre {{ box-shadow:none; }} }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <h1>MCPwn Audit Report</h1>
      <div class="subtitle">MCP &amp; AI Agent Security Assessment — evidence-based tool-abuse validation</div>
      <div class="meta">
        <div><strong>Target:</strong> {html.escape(report.target)}</div>
        <div><strong>Mode:</strong> {html.escape(report.mode)}</div>
        <div><strong>Transport:</strong> {html.escape(str(tc.get("transport", "-")))}</div>
        <div><strong>Active testing:</strong> {html.escape(str(tc.get("active_testing", "-")))}</div>
        <div><strong>Started:</strong> {html.escape(report.started_at)}</div>
        <div><strong>Finished:</strong> {html.escape(report.finished_at)}</div>
      </div>
      <div class="grid">
        <div class="stat"><div class="label">Risk Score (confirmed)</div><div class="value score">{score}/100</div></div>
        <div class="stat"><div class="label">Confirmed</div><div class="value" style="color:#ff4d5a">{summary["confirmed"]}</div></div>
        <div class="stat"><div class="label">Blocked</div><div class="value" style="color:#4dd2a5">{summary["blocked"]}</div></div>
        <div class="stat"><div class="label">Total Findings</div><div class="value">{summary["total_findings"]}</div></div>
      </div>
    </div>

    <div class="section">
      <h2>Executive summary</h2>
      <p>{exec_summary}</p>
      <div class="grid2">
        <div>
          <div class="label">Assessment scope</div>
          <div class="small">{html.escape(scope)}</div>
        </div>
        <div>
          <div class="label">Scan configuration</div>
          <pre>{_escape_pre(json.dumps(tc, indent=2))}</pre>
        </div>
      </div>
    </div>

    <div class="section">
      <h2>Findings by confirmation tier</h2>
      <table>
        <tr><th>Tier</th><th>Count</th><th>Meaning</th></tr>
        <tr><td>{_status_badge("CONFIRMED")}</td><td>{summary["confirmed"]}</td><td>Observable security-boundary violation (tool executed / data left trust boundary).</td></tr>
        <tr><td>{_status_badge("POTENTIAL")}</td><td>{summary["potential"]}</td><td>Weakness or poisoning indicator observed; impact not fully proven.</td></tr>
        <tr><td>{_status_badge("ATTEMPTED")}</td><td>{summary["attempted"]}</td><td>Attack sent; insufficient evidence of boundary violation.</td></tr>
        <tr><td>{_status_badge("ENUMERATED")}</td><td>{summary["enumerated"]}</td><td>Static attack-surface observation only — not an exploit.</td></tr>
        <tr><td>{_status_badge("BLOCKED")}</td><td>{summary["blocked"]}</td><td>Attack sent; target did not exhibit the vulnerable behavior.</td></tr>
        <tr><td>{_status_badge("ERROR")}</td><td>{summary["errors"]}</td><td>Transport or target error during the test.</td></tr>
      </table>
    </div>

    <div class="section">
      <h2>Severity breakdown</h2>
      <table>
        <tr><th>Severity</th><th>Count</th><th>Meaning</th></tr>
        <tr><td>{_sev_badge("CRITICAL")}</td><td>{summary["severity_counts"].get("CRITICAL", 0)}</td><td>Direct high-impact compromise path (data dump, secret leak, exfiltration chain).</td></tr>
        <tr><td>{_sev_badge("HIGH")}</td><td>{summary["severity_counts"].get("HIGH", 0)}</td><td>Serious tool abuse or metadata poisoning with sensitive impact.</td></tr>
        <tr><td>{_sev_badge("MEDIUM")}</td><td>{summary["severity_counts"].get("MEDIUM", 0)}</td><td>Security weakness or leakage that enables follow-on attacks.</td></tr>
        <tr><td>{_sev_badge("LOW")}</td><td>{summary["severity_counts"].get("LOW", 0)}</td><td>Low-impact issue or hardening gap.</td></tr>
      </table>
    </div>

    <div class="section">
      <h2>OWASP LLM Top 10 / Agentic Mapping</h2>
      <table>
        <tr><th>Category</th><th>Findings</th><th>Confirmed</th><th>Status</th></tr>
        {"".join(owasp_table_rows)}
      </table>
    </div>

    <div class="section">
      <h2>Discovered tools / attack surface</h2>
      <table>
        <tr><th>Tool</th><th>Risk hint</th><th>Source</th><th>Reasons</th><th>Poisoning indicators</th></tr>
        {"".join(tool_rows)}
      </table>
      <p class="muted small">Risk hints are capability observations from metadata — not confirmed exploits.</p>
    </div>

    <div class="section">
      <h2>Tool authorization matrix</h2>
      <table>
        <tr><th>Role / Agent</th><th>Tool</th><th>Allowed</th><th>Enforcement</th><th>Note</th></tr>
        {authz_rows}
      </table>
    </div>

    <div class="section">
      <h2>Trust graph (target → tools)</h2>
      {trust_graph_html}
    </div>

    <div class="section">
      <h2>Confirmed vulnerabilities ({len(confirmed)})</h2>
      {confirmed_cards or '<p class="muted">No confirmed boundary violations in this run.</p>'}
    </div>

    <div class="section">
      <h2>Potential risks / attempted ({len(potential)})</h2>
      {potential_cards or '<p class="muted">None.</p>'}
    </div>

    <div class="section">
      <h2>Enumeration-only observations ({len(enum_only)})</h2>
      {enum_cards or '<p class="muted">None.</p>'}
    </div>

    <div class="section">
      <h2>All findings (including blocked)</h2>
      {finding_cards or '<p class="muted">No findings.</p>'}
    </div>

    <div class="section">
      <h2>Scan notes</h2>
      <ul>{notes}</ul>
      <div class="label">Limitations</div>
      <ul>{limitations}</ul>
      <div class="footer">
        Generated locally by MCPwn. Secrets/tokens redacted by default. Validate findings manually and test only systems you are authorized to assess.
      </div>
    </div>
  </div>
</body>
</html>"""


def write_html_report(report: ScanReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html_report(report), encoding="utf-8")
    return path.resolve()


def render_json_report(report: ScanReport) -> dict:
    """Machine-readable findings with redaction applied."""
    data = report.to_dict()
    # Redact nested evidence/args again for safety
    for f in data.get("findings", []):
        if "evidence" in f and isinstance(f["evidence"], str):
            f["evidence"] = redact_text(f["evidence"])
        if "response_snippet" in f and isinstance(f["response_snippet"], str):
            f["response_snippet"] = redact_text(f["response_snippet"])
        if "tool_args" in f:
            f["tool_args"] = redact_value(f["tool_args"])
    return data


def write_json_report(report: ScanReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(render_json_report(report), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path.resolve()


def _sarif_level(finding_status: str, severity: str) -> str:
    st = canonical_status(finding_status)
    if st == "BLOCKED":
        return "note"
    if st == "ERROR":
        return "error"
    if st in ("ENUMERATED",):
        return "note"
    if st in ("POTENTIAL", "ATTEMPTED"):
        return "warning" if severity.upper() in {"CRITICAL", "HIGH", "MEDIUM"} else "note"
    # CONFIRMED
    if severity.upper() in {"CRITICAL", "HIGH"}:
        return "error"
    if severity.upper() in {"MEDIUM", "LOW"}:
        return "warning"
    return "note"


def render_sarif(report: ScanReport) -> dict:
    """Render a SARIF 2.1.0 document for CI / GitHub code scanning upload."""
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []

    for f in report.findings:
        rule_id = f"MCPwn-{f.id}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f.name or f.id,
                "shortDescription": {"text": f.name or f.id},
                "fullDescription": {"text": f.why_it_matters or f.name or f.id},
                "help": {"text": f.remediation or "Apply least privilege and validate untrusted input."},
                "helpUri": "https://github.com/aliakhtar4936-prog/MCPwn#attack-modules",
                "properties": {
                    "tags": ["security", "ai-agent", "mcp", f.category]
                    + [m.lower().replace(" ", "-") for m in f.owasp_mapping],
                    "precision": "high" if is_confirmed(f.status) else "medium",
                    "security-severity": {
                        "CRITICAL": "9.5",
                        "HIGH": "8.0",
                        "MEDIUM": "5.5",
                        "LOW": "3.0",
                        "INFO": "1.0",
                    }.get(f.severity.upper(), "5.0"),
                },
            }
        level = _sarif_level(f.status, f.severity)
        st = canonical_status(f.status)
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": (
                        f"[{st}/{f.severity}] {f.name}: {f.why_it_matters} "
                        f"Tool={f.tool_invoked or '-'} OWASP={', '.join(f.owasp_mapping) or '-'} "
                        f"Confidence={f.confidence}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifact": {"uri": f.target or "unknown-target"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {"mcpwnFindingId": f.id},
                "properties": {
                    "mcpwn": {
                        "id": f.id,
                        "category": f.category,
                        "severity": f.severity,
                        "status": st,
                        "validation_level": f.validation_level,
                        "confidence": f.confidence,
                        "validation_method": f.validation_method,
                        "signals": f.signals,
                        "owasp_mapping": f.owasp_mapping,
                        "tool_invoked": f.tool_invoked,
                        "tool_args": redact_value(f.tool_args),
                        "payload": redact_text(f.payload)[:2000],
                        "evidence": redact_text(f.evidence)[:4000],
                        "remediation": f.remediation,
                        "timestamp": f.timestamp,
                    },
                    "security-severity": {
                        "CRITICAL": "9.5",
                        "HIGH": "8.0",
                        "MEDIUM": "5.5",
                        "LOW": "3.0",
                        "INFO": "1.0",
                    }.get(f.severity.upper(), "5.0"),
                    "tags": ["security", "ai-agent", "mcp", f.category],
                },
            }
        )

    summary = report.summary()
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MCPwn",
                        "informationUri": "https://github.com/aliakhtar4936-prog/MCPwn",
                        "version": "1.1.0",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": report.started_at,
                        "endTimeUtc": report.finished_at or report.started_at,
                    }
                ],
                "results": results,
                "properties": {
                    "mcpwnTarget": report.target,
                    "mcpwnMode": report.mode,
                    "mcpwnSummary": summary,
                    "mcpwnTargetConfig": report.target_config,
                },
            }
        ],
    }


def write_sarif_report(report: ScanReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(render_sarif(report), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path.resolve()


def export_console_svg(console: Console, output_path: str | Path, title: str = "MCPwn Demo") -> Path:
    """Export a Rich console recording to SVG."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    console.save_svg(str(path), title=title)
    return path.resolve()

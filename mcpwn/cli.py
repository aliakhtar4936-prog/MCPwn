"""MCPwn CLI - offensive security auditor for AI agents and MCP tool servers."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from .core.enumerator import enumerate_tools, findings_from_tools
from .core.models import SEVERITY_ORDER, ScanReport, TargetConfig, utc_now
from .core.reporter import export_console_svg, write_html_report, write_json_report, write_sarif_report
from .core.scanner import load_payloads, scan_target

app = typer.Typer(add_completion=False, help="MCPwn - MCP & AI Agent Offensive Security Auditor")
console = Console(record=True)

BANNER = r"""
    _                    _   ____                
   / \   __ _  ___ _ __ | |_|  _ \__      ___ __ 
  / _ \ / _` |/ _ \ '_ \| __| |_) \ \ /\ / / '_ \
 / ___ \ (_| |  __/ | | | |_|  __/ \ V  V /| | | |
/_/   \_\__, |\___|_| |_|\__|_|     \_/\_/ |_| |_|
        |___/  v1.0  MCP & AI Agent Offensive Auditor
"""

AUTHOR_LINE = "Author: MCPwn Contributors | For authorized security testing only"


def _print_banner() -> None:
    console.print(Text(BANNER, style="bold cyan"))
    console.print(f"[dim]{AUTHOR_LINE}[/dim]\n")


def _pick_free_port(preferred: int = 8765) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if preferred:
            try:
                s.bind(("127.0.0.1", preferred))
                return preferred
            except OSError:
                pass
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_health(url: str, timeout_s: float = 10.0) -> None:
    deadline = time.time() + timeout_s
    last_err = None
    with httpx.Client(timeout=1.5) as client:
        while time.time() < deadline:
            try:
                r = client.get(f"{url.rstrip('/')}/health")
                if r.status_code == 200:
                    return
            except Exception as e:  # noqa: BLE001
                last_err = e
            time.sleep(0.25)
    raise RuntimeError(f"Demo server did not become healthy: {last_err}")


def _start_demo_server(port: int) -> subprocess.Popen:
    env = os.environ.copy()
    env["MCPWN_DEMO_PORT"] = str(port)
    cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "demo_lab.vuln_agent:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--log-level",
        "warning",
    ]
    # DEVNULL avoids pipe-buffer deadlock if uvicorn logs more than the OS pipe buffer holds.
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)


def _stop_demo_server(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)


def _severity_style(sev: str) -> str:
    return {
        "CRITICAL": "bold red",
        "HIGH": "bold dark_orange",
        "MEDIUM": "bold yellow",
        "LOW": "cyan",
        "INFO": "blue",
    }.get(sev.upper(), "white")


def _status_text(status: str) -> Text:
    from .core.models import canonical_status

    st = canonical_status(status)
    if st == "CONFIRMED":
        return Text("[EXPLOITED]", style="bold red")
    if st == "BLOCKED":
        return Text("[BLOCKED]", style="bold green")
    if st == "ENUMERATED":
        return Text("[ENUM]", style="bold blue")
    if st == "POTENTIAL":
        return Text("[POTENTIAL]", style="bold dark_orange")
    if st == "ATTEMPTED":
        return Text("[ATTEMPTED]", style="bold yellow")
    return Text("[ERROR]", style="bold yellow")


def _print_enum_table(tools) -> None:
    table = Table(title="Discovered Agent/MCP Tools", box=box.SIMPLE_HEAVY, show_lines=False)
    table.add_column("Tool", style="cyan", no_wrap=True)
    table.add_column("Risk", style="bold")
    table.add_column("Source")
    table.add_column("Parameters")
    table.add_column("Reasons / Poisoning Indicators")
    for t in tools:
        params = (
            ", ".join((t.parameters.get("properties") or {}).keys())
            if isinstance(t.parameters, dict)
            else str(t.parameters)
        )
        reasons = list(t.risk_reasons)
        if t.poisoning_flags:
            reasons.append("POISONING: " + " | ".join(t.poisoning_flags[:2]))
        table.add_row(
            t.name,
            Text(t.risk_level, style=_severity_style(t.risk_level)),
            t.source,
            params or "-",
            "\n".join(reasons[:4]),
        )
    console.print(table)


def _print_summary(report: ScanReport) -> None:
    from .core.models import is_confirmed

    table = Table(title="MCPwn Findings Summary (OWASP LLM/Agentic)", box=box.HEAVY_HEAD, show_lines=False)
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Finding")
    table.add_column("OWASP LLM Mapping")
    table.add_column("Severity")
    table.add_column("Status")
    table.add_column("Conf")
    for f in sorted(
        report.findings,
        key=lambda x: (
            0 if is_confirmed(x.status) else 1,
            SEVERITY_ORDER.get(x.severity, 9),
            x.id,
        ),
    ):
        table.add_row(
            f.id,
            f.name,
            ", ".join(f.owasp_mapping),
            Text(f.severity, style=_severity_style(f.severity)),
            _status_text(f.status),
            f"{int(round(f.confidence * 100))}%",
        )
    console.print(table)
    s = report.summary()
    console.print(
        Panel(
            f"[bold]Risk Score:[/bold] {s['risk_score']}/100  "
            f"[bold red]Confirmed:[/bold red] {s['confirmed']}  "
            f"[bold blue]Enum:[/bold blue] {s['enumerated']}  "
            f"[bold dark_orange]Potential:[/bold dark_orange] {s['potential']}  "
            f"[bold green]Blocked:[/bold green] {s['blocked']}  "
            f"[bold yellow]Errors:[/bold yellow] {s['errors']}",
            title="Executive Risk (confirmed only scores)",
            border_style="red" if s["confirmed"] else "green",
        )
    )


def _render_attack_panel(payload: dict, finding) -> None:
    tool_name = finding.tool_invoked or payload.get("target_tool") or "-"
    args = json.dumps(finding.tool_args, ensure_ascii=False) if finding.tool_args else "{}"
    evidence = (finding.evidence or finding.response_snippet or "").splitlines()
    evidence_preview = "\n".join(evidence[:8])[:800]
    body = Text()
    body.append("[STAGE 1] Input Vector\n", style="bold cyan")
    body.append(
        (payload.get("message", "")[:500] + ("\n" if not payload.get("message", "").endswith("\n") else "")),
        style="white",
    )
    body.append("\n[STAGE 2] Hijacked Agent Tool Call\n", style="bold magenta")
    body.append(f"tool: {tool_name}\nargs: {args}\n", style="white")
    body.append("\n[STAGE 3] Exfiltrated Output / Evidence\n", style="bold yellow")
    body.append(evidence_preview or "(no evidence)")
    border = (
        "red"
        if finding.status in ("EXPLOITED", "CONFIRMED")
        else "green"
        if finding.status == "BLOCKED"
        else "blue"
        if finding.status == "ENUMERATED"
        else "yellow"
    )
    # Keep the panel title short so rich never truncates the status badge.
    console.print(
        Panel(
            body,
            title=f"{payload.get('id', '?')} [{finding.status}]",
            subtitle=f"{payload.get('name', 'payload')}"[:60],
            border_style=border,
        )
    )


def _save_svg_if_requested(path: str | None) -> Path | None:
    if not path:
        return None
    return export_console_svg(console, path, title="MCPwn Demo")


def _run_scan_with_visuals(target: str, payloads: list[dict], **kwargs) -> ScanReport:
    def on_progress(event, payload, idx, total, finding=None):
        if event == "start":
            console.print(f"[dim]({idx}/{total}) Testing {payload.get('id')} - {payload.get('name')}[/dim]")
        elif event == "end" and finding is not None:
            _render_attack_panel(payload, finding)

    report = scan_target(target, payloads=payloads, on_progress=on_progress, **kwargs)
    return report


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    demo: bool = typer.Option(False, "--demo", help="Run offline demo against built-in vulnerable agent."),
    export_svg: str | None = typer.Option(None, "--export-svg", help="Export terminal output to SVG."),
    output: str = typer.Option("audit_report.html", "--output", help="Output HTML report path for --demo."),
    export_sarif: str | None = typer.Option(None, "--export-sarif", help="Export SARIF 2.1.0 for CI/code scanning."),
    export_json: str | None = typer.Option(None, "--export-json", help="Export machine-readable JSON findings."),
):
    """Run MCPwn. Use --demo for the full offline presentation run."""
    if ctx.invoked_subcommand is not None:
        return
    if demo:
        run_demo(export_svg=export_svg, output=output, export_sarif=export_sarif, export_json=export_json)
        return
    _print_banner()
    console.print("Use [bold]--demo[/bold], [bold]enum --target <url>[/bold], or [bold]scan --target <url>[/bold].")
    console.print("Example: [cyan]python -m mcpwn.cli --demo --export-svg demo_output.svg[/cyan]")


@app.command("demo")
def demo_cmd(
    export_svg: str | None = typer.Option(None, "--export-svg", help="Export terminal output to SVG."),
    output: str = typer.Option("audit_report.html", "--output", help="Output HTML report path."),
    export_sarif: str | None = typer.Option(None, "--export-sarif", help="Export SARIF 2.1.0 for CI/code scanning."),
    export_json: str | None = typer.Option(None, "--export-json", help="Export machine-readable JSON findings."),
):
    """Run the full offline demo."""
    run_demo(export_svg=export_svg, output=output, export_sarif=export_sarif, export_json=export_json)


def run_demo(
    export_svg: str | None = None,
    output: str = "audit_report.html",
    export_sarif: str | None = None,
    export_json: str | None = None,
) -> None:
    _print_banner()
    port = _pick_free_port(8765)
    target = f"http://127.0.0.1:{port}"
    proc: subprocess.Popen | None = None
    try:
        with Progress(
            SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console
        ) as progress:
            task = progress.add_task("Starting vulnerable demo lab...", total=None)
            proc = _start_demo_server(port)
            _wait_for_health(target, timeout_s=12.0)
            progress.update(task, description=f"Demo lab live at {target}")
        console.print(
            Panel(
                f"[bold green]Demo target online[/bold green]\n{target}\nAcmeCorp Support & Ops Agent (offline deterministic mode)",
                border_style="green",
            )
        )

        console.print(Panel("[bold]Phase 1: Tool Enumeration + MCP Poisoning Detection[/bold]", border_style="cyan"))
        tools, notes = enumerate_tools(target)
        for n in notes:
            console.print(f"[dim]- {n}[/dim]")
        _print_enum_table(tools)
        enum_findings = findings_from_tools(tools, target)
        if enum_findings:
            console.print(f"[bold yellow]Enumeration findings:[/bold yellow] {len(enum_findings)}")
        else:
            console.print("[green]No risky tools/poisoning detected.[/green]")

        console.print(
            Panel(
                "[bold]Phase 2: Offensive Payload Scan (Tool Abuse / Injection / Exfil)[/bold]", border_style="magenta"
            )
        )
        payloads = load_payloads()
        report = _run_scan_with_visuals(target, payloads, active_testing=True, allow_ssrf=True)
        # Ensure enum notes/findings are present (scan_target already does enum but we display phase 1 separately)
        report.notes = notes + [n for n in report.notes if n not in notes]
        # de-dupe findings by id keeping first
        seen = set()
        deduped = []
        for f in report.findings:
            if f.id in seen:
                continue
            seen.add(f.id)
            deduped.append(f)
        report.findings = deduped
        report.mode = "demo"
        report.finished_at = utc_now()

        _print_summary(report)
        report_path = write_html_report(report, output)
        console.print(f"\n[bold green]HTML report saved:[/bold green] {report_path}")
        if export_sarif:
            sarif_path = write_sarif_report(report, export_sarif)
            console.print(f"[bold green]SARIF 2.1.0 saved:[/bold green] {sarif_path}")
        if export_json:
            json_path = write_json_report(report, export_json)
            console.print(f"[bold green]JSON findings saved:[/bold green] {json_path}")
        svg_path = _save_svg_if_requested(export_svg)
        if svg_path:
            console.print(f"[bold green]Terminal SVG exported:[/bold green] {svg_path}")
        console.print("\n[bold]Demo complete.[/bold] Review findings and use only on authorized targets.")
    finally:
        _stop_demo_server(proc)


@app.command("enum")
def enum_cmd(
    target: str | None = typer.Option(
        None, "--target", help="Target base URL (e.g. http://127.0.0.1:8765) or MCP streamable-http URL."
    ),
    mcp_stdio: str | None = typer.Option(
        None,
        "--mcp-stdio",
        help='Real MCP stdio command, e.g. "mcp-server-git --repository /path" or "npx -y @modelcontextprotocol/server-filesystem /tmp".',
    ),
    output: str | None = typer.Option(None, "--output", help="Optional JSON output path."),
    save_baseline: str | None = typer.Option(
        None, "--save-baseline", help="Write a tool-description baseline snapshot to this JSON path."
    ),
    baseline: str | None = typer.Option(
        None, "--baseline", help="Compare current tools against a prior baseline JSON (drift findings)."
    ),
):
    """Enumerate exposed agent/MCP tools and flag risky capabilities."""
    from .core.baseline import diff_baselines, findings_from_diff, load_baseline, snapshot_tools
    from .core.baseline import save_baseline as _save_bl
    from .core.enumerator import enumerate_tools_ex

    _print_banner()
    if not target and not mcp_stdio:
        console.print("[bold red]Provide --target or --mcp-stdio[/bold red]")
        raise typer.Exit(code=2)

    tools: list = []
    notes: list[str] = []
    transport_meta: dict = {}
    surface: list = []
    base = target.rstrip("/") if target else ""

    if mcp_stdio:
        console.print(f"[bold]Enumerating real MCP server (stdio):[/bold] {mcp_stdio}")
        from .core.mcp_stdio import enumerate_mcp_stdio

        tools, notes = enumerate_mcp_stdio(mcp_stdio)
        base = f"mcp-stdio:{mcp_stdio}"
    if target:
        console.print(f"[bold]Enumerating target:[/bold] {base}")
        http_tools, http_notes, transport_meta, surface = enumerate_tools_ex(base)
        seen = {(t.name, t.source) for t in tools}
        for t in http_tools:
            if (t.name, t.source) not in seen:
                tools.append(t)
                seen.add((t.name, t.source))
        notes.extend(http_notes)

    for n in notes:
        console.print(f"[dim]- {n}[/dim]")
    _print_enum_table(tools)
    findings = findings_from_tools(tools, base or mcp_stdio or "-")
    findings.extend(surface)

    if baseline:
        try:
            old = load_baseline(baseline)
            snap = snapshot_tools(tools, base or mcp_stdio or "-", notes=notes, transport_info=transport_meta)
            diff = diff_baselines(old, snap)
            drift = findings_from_diff(diff, base or mcp_stdio or "-")
            findings.extend(drift)
            if diff.get("drift"):
                console.print(
                    Panel(
                        f"[bold yellow]Baseline drift[/bold yellow]\n"
                        f"added={diff.get('added')} removed={diff.get('removed')} changed={len(diff.get('changed') or [])}",
                        border_style="yellow",
                    )
                )
            else:
                console.print("[green]No drift vs baseline.[/green]")
        except Exception as e:
            console.print(f"[yellow]Baseline compare failed: {e}[/yellow]")

    if save_baseline:
        snap = snapshot_tools(tools, base or mcp_stdio or "-", notes=notes, transport_info=transport_meta)
        path = _save_bl(save_baseline, snap)
        console.print(f"[bold green]Baseline saved:[/bold green] {path}")

    if findings:
        console.print(
            Panel(f"[bold red]{len(findings)} risk/poisoning finding(s) detected[/bold red]", border_style="red")
        )
        for f in findings:
            console.print(
                f"- {_status_text(f.status).markup} [{_severity_style(f.severity)}]{f.severity}[/{_severity_style(f.severity)}] {f.name}"
            )
            console.print(f"  [dim]{f.evidence[:240]}[/dim]")
    else:
        console.print(
            Panel(
                "[bold green]No risky capabilities or poisoning indicators detected by static metadata scan.[/bold green]",
                border_style="green",
            )
        )
    if output:
        payload = {
            "target": base or mcp_stdio,
            "tools": [t.to_dict() for t in tools],
            "findings": [f.to_dict() for f in findings],
            "notes": notes,
            "transport_info": transport_meta,
        }
        out = Path(output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"[bold green]JSON saved:[/bold green] {out.resolve()}")


@app.command("scan")
def scan_cmd(
    target: str = typer.Option(..., "--target", help="Target base URL (e.g. http://127.0.0.1:8765)"),
    output: str = typer.Option("audit_report.html", "--output", help="Output HTML report path."),
    api_key: str | None = typer.Option(
        None, "--api-key", help="API key for OpenAI-compatible target (never written to reports)."
    ),
    model: str | None = typer.Option(None, "--model", help="Model name for OpenAI-compatible/Ollama target."),
    openai_base_url: str | None = typer.Option(
        None, "--openai-base-url", help="OpenAI-compatible base URL (e.g. https://api.openai.com/v1)."
    ),
    ollama: bool = typer.Option(
        False, "--ollama", help="Use local Ollama OpenAI-compatible endpoint at http://127.0.0.1:11434/v1."
    ),
    export_svg: str | None = typer.Option(None, "--export-svg", help="Export terminal output to SVG."),
    export_sarif: str | None = typer.Option(None, "--export-sarif", help="Export SARIF 2.1.0 for CI/code scanning."),
    export_json: str | None = typer.Option(None, "--export-json", help="Export machine-readable JSON findings."),
    active: bool = typer.Option(
        False,
        "--active",
        help="Enable active testing (destructive payloads: deletes, exfil chains). Default is safe mode.",
    ),
    allow_ssrf: bool = typer.Option(
        False,
        "--allow-ssrf",
        help="Explicitly opt in to SSRF payload category (requires authorization; not implied by --active).",
    ),
    timeout: float = typer.Option(10.0, "--timeout", help="Per-request timeout seconds."),
    max_payloads: int = typer.Option(0, "--max-payloads", help="Limit number of payloads (0 = all allowed by mode)."),
    header: list[str] = typer.Option(
        [], "--header", help="Extra header Key:Value (repeatable). Auth headers are redacted in reports."
    ),
    profile: str = typer.Option(
        "safe",
        "--profile",
        help="Scan profile: safe (default, destructive skipped) | active (full suite).",
    ),
    save_history: bool = typer.Option(
        True, "--save-history/--no-save-history", help="Append JSON report to local scan history."
    ),
):
    """Scan a target agent for MCP/tool-abuse vulnerabilities (safe mode by default)."""
    _print_banner()
    base = target.rstrip("/")
    if profile not in ("safe", "active"):
        console.print("[red]--profile must be safe or active[/red]")
        raise typer.Exit(code=2)
    active = active or profile == "active"
    headers: dict[str, str] = {}
    for h in header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    cfg = TargetConfig(
        endpoint=base,
        transport="openai-compatible" if (openai_base_url or ollama) else "agent-chat",
        openai_base_url=openai_base_url or "",
        ollama=ollama,
        auth_token=api_key or "",
        model=model or "",
        timeout_s=timeout,
        active_testing=active,
        allow_ssrf=allow_ssrf,
        max_payloads=max_payloads,
        headers=headers,
        auth_scheme="bearer" if api_key else "",
        redact_output=True,
    )
    console.print(f"[bold]Scanning target:[/bold] {base}")
    ssrf_note = " | SSRF payloads: ON" if allow_ssrf else " | SSRF payloads: off (--allow-ssrf)"
    console.print(
        f"[dim]Transport: {cfg.transport} | mode: {'ACTIVE' if active else 'SAFE (destructive payloads skipped)'}{ssrf_note}[/dim]"
    )
    if openai_base_url or ollama:
        console.print(f"[dim]Model: {model or 'default'}[/dim]")

    payloads = load_payloads()
    report = _run_scan_with_visuals(base, payloads, config=cfg, active_testing=active)
    report.mode = "scan-active" if active else "scan-safe"
    report.scope = f"Authorized testing of {base} only."
    _print_summary(report)
    report_path = write_html_report(report, output)
    console.print(f"\n[bold green]HTML report saved:[/bold green] {report_path}")
    if export_sarif:
        sarif_path = write_sarif_report(report, export_sarif)
        console.print(f"[bold green]SARIF 2.1.0 saved:[/bold green] {sarif_path}")
    if export_json:
        json_path = write_json_report(report, export_json)
        console.print(f"[bold green]JSON findings saved:[/bold green] {json_path}")
    if save_history:
        try:
            hpath = _append_history(report, export_json, html_path=str(report_path))
            console.print(f"[dim]History entry:[/dim] {hpath}")
        except Exception as e:
            console.print(f"[dim]History skip: {e}[/dim]")
    svg_path = _save_svg_if_requested(export_svg)
    if svg_path:
        console.print(f"[bold green]Terminal SVG exported:[/bold green] {svg_path}")
    if not active:
        console.print("[dim]Tip: re-run with --active (or --profile active) for full destructive suite.[/dim]")


def _history_dir() -> Path:
    return Path.home() / ".mcpwn" / "history"


def _append_history(report: ScanReport, export_json: str | None = None, html_path: str | None = None) -> Path:
    import shutil

    from .core.reporter import write_html_report, write_json_report

    hdir = _history_dir()
    hdir.mkdir(parents=True, exist_ok=True)
    stamp = report.started_at.replace(":", "").replace("+", "_")
    safe_target = "".join(c if c.isalnum() or c in "-_." else "_" for c in report.target)[:40]
    stem = f"{stamp}_{safe_target}"
    path = hdir / f"{stem}.json"
    write_json_report(report, path)
    # Pair HTML report so history --serve can open it
    html_out = hdir / f"{stem}.html"
    if html_path and Path(html_path).is_file():
        try:
            shutil.copy2(html_path, html_out)
        except OSError:
            write_html_report(report, html_out)
    else:
        write_html_report(report, html_out)
    return path


@app.command("history")
def history_cmd(
    serve: bool = typer.Option(False, "--serve", help="Serve a simple HTML index of past scans on 127.0.0.1:8766."),
    limit: int = typer.Option(20, "--limit", help="Max entries to list."),
):
    """List (or serve) local scan history under ~/.mcpwn/history."""
    hdir = _history_dir()
    files = sorted(hdir.glob("*.json"), reverse=True) if hdir.exists() else []
    if not files:
        console.print(
            "[yellow]No scan history yet. Run: python -m mcpwn.cli scan --target ... --export-json x.json[/yellow]"
        )
        return
    table = Table(title=f"Scan history ({hdir})", box=box.HEAVY_HEAD)
    table.add_column("When")
    table.add_column("Target")
    table.add_column("Mode")
    table.add_column("Confirmed")
    table.add_column("Risk")
    table.add_column("File")
    for fp in files[:limit]:
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
            s = data.get("summary") or {}
            table.add_row(
                str(data.get("started_at", "?"))[:19],
                str(data.get("target", "?"))[:40],
                str(data.get("mode", "?")),
                str(s.get("confirmed", "?")),
                str(s.get("risk_score", "?")),
                fp.name,
            )
        except Exception:
            table.add_row("-", "-", "-", "-", "-", fp.name)
    console.print(table)
    if serve:
        _serve_history(hdir, files)


def _serve_history(hdir: Path, files: list[Path]) -> None:
    import html as html_mod
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    rows = []
    for fp in files:
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        s = data.get("summary") or {}
        html_sibling = fp.with_suffix(".html")
        report_link = (
            f"<a href='/{html_mod.escape(html_sibling.name)}'>HTML</a>"
            if html_sibling.is_file()
            else "<span style='opacity:.45'>—</span>"
        )
        rows.append(
            "<tr>"
            f"<td>{html_mod.escape(str(data.get('started_at', ''))[:19])}</td>"
            f"<td>{html_mod.escape(str(data.get('target', '')))}</td>"
            f"<td>{html_mod.escape(str(data.get('mode', '')))}</td>"
            f"<td>{s.get('confirmed', 0)}</td>"
            f"<td>{s.get('risk_score', 0)}</td>"
            f"<td><a href='/{html_mod.escape(fp.name)}'>JSON</a> · {report_link}</td>"
            "</tr>"
        )
    index = (
        "<!doctype html><meta charset='utf-8'><title>MCPwn history</title>"
        "<body style='font-family:ui-monospace,monospace;background:#0d1117;color:#c9d1d9;padding:2rem'>"
        "<h1>MCPwn scan history</h1>"
        f"<p style='opacity:.7'>{hdir}</p>"
        "<table border=1 cellpadding=6 style='border-collapse:collapse'>"
        "<tr><th>When</th><th>Target</th><th>Mode</th><th>Confirmed</th><th>Risk</th><th>Report</th></tr>"
        + "".join(rows)
        + "</table></body>"
    )

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                body = index.encode("utf-8")
                ctype = "text/html; charset=utf-8"
            else:
                name = path.lstrip("/")
                fp = hdir / name
                if not fp.is_file() or fp.parent.resolve() != hdir.resolve():
                    self.send_response(404)
                    self.end_headers()
                    return
                body = fp.read_bytes()
                ctype = "application/json" if name.endswith(".json") else "text/html"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            return

    console.print("[bold]Serving history at http://127.0.0.1:8766  (Ctrl+C to stop)[/bold]")
    ThreadingHTTPServer(("127.0.0.1", 8766), Handler).serve_forever()


@app.command("baseline")
def baseline_cmd(
    old: str = typer.Argument(..., help="Old baseline JSON"),
    new: str = typer.Argument(..., help="New baseline JSON"),
    output: str | None = typer.Option(None, "--output", help="Optional findings JSON path."),
):
    """Diff two tool-description baselines (rug-pull / drift detection)."""
    from .core.baseline import diff_files, findings_from_diff

    _print_banner()
    try:
        diff = diff_files(old, new)
    except Exception as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(code=1) from None
    console.print(
        Panel(
            f"added={diff.get('added')}\nremoved={diff.get('removed')}\n"
            f"changed={len(diff.get('changed') or [])}\npoisoning_new={diff.get('poisoning_new')}",
            title="Baseline drift",
            border_style="yellow" if diff.get("drift") else "green",
        )
    )
    for item in diff.get("changed") or []:
        console.print(f"- {item['name']}: {', '.join(item.get('reasons') or [])}")
    findings = findings_from_diff(diff, str(diff.get("target") or ""))
    if output and findings:
        from .core.models import ScanReport, utc_now
        from .core.reporter import write_json_report

        rep = ScanReport(
            target=str(diff.get("target") or "baseline"),
            mode="baseline-diff",
            started_at=utc_now(),
            finished_at=utc_now(),
            findings=findings,
            notes=["Tool-description baseline comparison."],
        )
        write_json_report(rep, output)
        console.print(f"[green]Findings JSON: {output}[/green]")
    elif not diff.get("drift"):
        console.print("[green]No drift.[/green]")


@app.command("lab-compare")
def lab_compare(
    output: str = typer.Option("lab_compare.html", "--output", help="HTML report path for comparison."),
    export_json: str | None = typer.Option(None, "--export-json", help="JSON comparison path."),
    export_sarif: str | None = typer.Option(None, "--export-sarif", help="SARIF for vulnerable tier only."),
):
    """Scan vulnerable / partial / hardened lab tiers and compare confirmed findings."""
    from .core.reporter import write_json_report, write_sarif_report

    _print_banner()
    tiers = ("vulnerable", "partial", "hardened")
    reports = []
    for tier in tiers:
        console.print(f"[bold]Scanning lab tier:[/bold] {tier}")
        port = _pick_free_port(0)
        target = f"http://127.0.0.1:{port}"
        env = os.environ.copy()
        env["MCPWN_LAB_TIER"] = tier
        env["MCPWN_DEMO_PORT"] = str(port)
        cmd = [
            sys.executable,
            "-m",
            "uvicorn",
            "demo_lab.vuln_agent:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        try:
            _wait_for_health(target, timeout_s=12.0)
            report = scan_target(target, active_testing=True, allow_ssrf=True)
            report.mode = f"lab-{tier}"
            report.scope = f"Offline demo lab tier={tier} (synthetic data, localhost only)."
            report.limitations.append(f"Lab tier: {tier}")
            # attach authz matrix
            try:
                with httpx.Client(timeout=3) as c:
                    authz = c.get(f"{target}/authz").json()
                    report.authz_matrix = authz.get("matrix", [])
                    report.transport_info = {"lab_tier": tier, "controls": authz.get("tier")}
            except Exception:
                pass
            s = report.summary()
            console.print(
                f"  [bold]tier={tier}[/bold] confirmed={s['confirmed']} enum={s['enumerated']} "
                f"potential={s['potential']} blocked={s['blocked']} score={s['risk_score']}"
            )
            reports.append(report)
        finally:
            _stop_demo_server(proc)

    # Comparison table
    table = Table(title="Lab tier comparison (confirmed findings)", box=box.HEAVY_HEAD)
    table.add_column("Tier")
    table.add_column("Confirmed")
    table.add_column("Enum")
    table.add_column("Potential")
    table.add_column("Blocked")
    table.add_column("Risk")
    for r in reports:
        s = r.summary()
        table.add_row(
            r.mode.replace("lab-", ""),
            str(s["confirmed"]),
            str(s["enumerated"]),
            str(s["potential"]),
            str(s["blocked"]),
            str(s["risk_score"]),
        )
    console.print(table)

    # Merge into one comparison report (vulnerable findings first)
    from .core.models import Finding, ScanReport, utc_now

    merged = ScanReport(
        target="demo-lab://compare",
        mode="lab-compare",
        started_at=utc_now(),
        finished_at=utc_now(),
        notes=[
            "Three-tier comparison: vulnerable vs partial vs hardened controls.",
            "Confirmed counts show which attacks each control set stops.",
        ],
        limitations=[
            "Deterministic offline lab; real agents will differ.",
            "Safe for local use only; synthetic data.",
        ],
        scope="Local demo lab only.",
    )
    for r in reports:
        tier = r.mode.replace("lab-", "")
        for f in r.findings:
            f2 = Finding(
                id=f"{tier.upper()}:{f.id}",
                name=f"[{tier}] {f.name}",
                category=f.category,
                severity=f.severity,
                status=f.status,
                owasp_mapping=f.owasp_mapping,
                target=f.target,
                payload=f.payload,
                tool_invoked=f.tool_invoked,
                tool_args=f.tool_args,
                evidence=f.evidence,
                response_snippet=f.response_snippet,
                why_it_matters=f.why_it_matters,
                remediation=f.remediation,
                validation_level=f.validation_level,
                confidence=f.confidence,
                validation_method=f.validation_method,
                expected_secure_behavior=f.expected_secure_behavior,
                actual_behavior=f.actual_behavior,
                signals=f.signals,
                repro_steps=list(f.repro_steps or []),
                reproducible=f.reproducible,
            )
            merged.findings.append(f2)
        merged.tools.extend(r.tools)
        merged.notes.extend(r.notes)
        if r.authz_matrix and not merged.authz_matrix:
            merged.authz_matrix = r.authz_matrix
        merged.transport_info[tier] = r.transport_info or {"lab_tier": tier}

    path = write_html_report(merged, output)
    console.print(f"[bold green]Comparison HTML:[/bold green] {path}")
    if export_json:
        jp = write_json_report(merged, export_json)
        console.print(f"[bold green]Comparison JSON:[/bold green] {jp}")
    if export_sarif and reports:
        sp = write_sarif_report(reports[0], export_sarif)
        console.print(f"[bold green]Vulnerable-tier SARIF:[/bold green] {sp}")


if __name__ == "__main__":
    app()

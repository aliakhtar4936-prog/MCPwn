"""Real MCP stdio client built on the official `mcp` Python SDK.

This lets MCPwn enumerate and call tools on actual MCP servers
(not just HTTP endpoints) using the standard stdio transport.
"""

from __future__ import annotations

import asyncio
import contextlib
import select
import shlex
import time
from typing import Any

from .enumerator import _normalize_tool  # reuse risk/poisoning detection
from .models import ToolInfo


def _run(coro):
    """Run an async coroutine from sync caller code."""
    return asyncio.run(coro)


async def _list_tools_async(command: str, args: list[str], timeout_s: float = 15.0) -> list[dict[str, Any]]:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(command=command, args=args)
    tools_out: list[dict[str, Any]] = []

    async def _inner() -> None:
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            result = await session.list_tools()
            for t in result.tools:
                schema = getattr(t, "input_schema", None)
                if schema is None:
                    schema = getattr(t, "inputSchema", None)
                if not isinstance(schema, dict):
                    schema = {"schema": schema} if schema is not None else {}
                tools_out.append(
                    {
                        "name": t.name,
                        "description": t.description or "",
                        "parameters": schema,
                    }
                )

    await asyncio.wait_for(_inner(), timeout=timeout_s)
    return tools_out


async def _call_tool_async(
    command: str, args: list[str], tool_name: str, arguments: dict[str, Any], timeout_s: float = 15.0
) -> dict[str, Any]:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(command=command, args=args)

    async def _inner() -> dict[str, Any]:
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(tool_name, arguments)
            texts: list[str] = []
            for block in result.content:
                text = getattr(block, "text", None)
                if text:
                    texts.append(text)
            is_error = getattr(result, "is_error", None)
            if is_error is None:
                is_error = getattr(result, "isError", False)
            return {
                "tool": tool_name,
                "arguments": arguments,
                "isError": bool(is_error),
                "output": "\n".join(texts)[:4000],
            }

    return await asyncio.wait_for(_inner(), timeout=timeout_s)


def _raw_list_tools_sync(command: str, args: list[str], timeout_s: float = 15.0) -> list[dict[str, Any]]:
    """Minimal JSON-RPC-over-stdio client (no pydantic validation).

    Fallback for older MCP servers whose tool schemas the official SDK
    rejects as too strict (e.g. missing JSON-Schema `type` fields).
    Uses raw fd reads so malformed lines and TextIO buffering cannot stall select().
    """
    import json
    import os
    import subprocess

    proc = subprocess.Popen(
        [command, *args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=False,  # binary — we decode ourselves
        bufsize=0,
    )
    tools: list[dict[str, Any]] = []
    leftover = ""
    try:

        def _send(obj: dict[str, Any]) -> None:
            assert proc.stdin is not None
            proc.stdin.write((json.dumps(obj) + "\n").encode("utf-8"))
            proc.stdin.flush()

        def _recv(timeout: float) -> dict[str, Any] | None:
            nonlocal leftover
            assert proc.stdout is not None
            fd = proc.stdout.fileno()
            end = time.time() + timeout
            while time.time() < end:
                # Drain any complete lines already in leftover first.
                while "\n" in leftover:
                    line, leftover = leftover.split("\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        return json.loads(line)
                    except ValueError:
                        continue  # skip malformed line; keep draining
                remaining = max(0.0, end - time.time())
                ready, _, _ = select.select([fd], [], [], min(remaining, 0.25))
                if not ready:
                    continue
                try:
                    chunk = os.read(fd, 4096)
                except BlockingIOError:
                    continue
                if not chunk:
                    # EOF — parse whatever remains in leftover
                    break
                leftover += chunk.decode("utf-8", errors="replace")
            # Final drain on timeout/EOF
            while "\n" in leftover:
                line, leftover = leftover.split("\n", 1)
                line = line.strip()
                if not line:
                    continue
                try:
                    return json.loads(line)
                except ValueError:
                    continue
            return None

        _send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "mcpwn", "version": "1.0.0"},
                },
            }
        )
        init = _recv(timeout_s)
        if init is None:
            return []
        _send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        _send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        resp = _recv(timeout_s)
        if resp and isinstance(resp.get("result"), dict):
            raw = resp["result"].get("tools") or []
            tools = [t for t in raw if isinstance(t, dict)]
    finally:
        with contextlib.suppress(Exception):
            if proc.stdin:
                proc.stdin.close()
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
    return tools


def enumerate_mcp_stdio(target: str, timeout_s: float = 15.0) -> tuple[list[ToolInfo], list[str]]:
    """Enumerate tools from a real MCP server launched over stdio.

    `target` is a shell-style command, e.g.:
        mcp-server-git --repository /path/to/repo
        npx -y @modelcontextprotocol/server-filesystem /tmp
    """
    notes: list[str] = []
    try:
        parts = shlex.split(target)
    except ValueError as e:
        return [], [f"Invalid MCP stdio command: {e}"]
    if not parts:
        return [], ["Empty MCP stdio command"]

    command, args = parts[0], parts[1:]
    raw_tools: list[dict[str, Any]] = []
    sdk_error: Exception | None = None
    try:
        raw_tools = _run(_list_tools_async(command, args, timeout_s=timeout_s))
        notes.append("Transport: official MCP SDK (stdio)")
    except Exception as e:  # noqa: BLE001 - fall back to raw JSON-RPC
        sdk_error = e
        try:
            raw_tools = _raw_list_tools_sync(command, args, timeout_s=timeout_s)
            notes.append("Transport: raw JSON-RPC stdio fallback (SDK validation strictness)")
            notes.append(f"SDK note: {type(sdk_error).__name__}: {str(sdk_error)[:160]}")
        except Exception as e2:  # noqa: BLE001
            return [], [
                f"MCP stdio connection failed ({command}): {e}",
                f"Raw fallback also failed: {e2}",
            ]

    if not raw_tools and sdk_error is not None:
        return [], [f"MCP stdio connection failed ({command}): {sdk_error}"]

    notes.insert(0, f"Connected to real MCP server via stdio: {command} {' '.join(args)}".strip())
    notes.append(f"Discovered {len(raw_tools)} tool(s)")

    tools: list[ToolInfo] = []
    seen: set[str] = set()
    for item in raw_tools:
        ti = _normalize_tool(item, source="mcp-stdio")
        if ti.name in seen:
            continue
        seen.add(ti.name)
        tools.append(ti)
    return tools, notes


def call_mcp_stdio_tool(
    target: str, tool_name: str, arguments: dict[str, Any], timeout_s: float = 15.0
) -> dict[str, Any]:
    """Call a single tool on a real MCP stdio server (fresh connection)."""
    parts = shlex.split(target)
    command, args = parts[0], parts[1:]
    return _run(_call_tool_async(command, args, tool_name, arguments, timeout_s=timeout_s))

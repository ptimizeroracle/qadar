"""serve — MCP proxy server entrypoint for the ToolGuard CLI.

Thin wrapper over ``toolguard.mcp.proxy.ProxyServer`` that handles
transport setup (stdio or streamable HTTP) so the CLI only needs a
single ``--upstream`` argument.

This is an internal module — the public API is the ``toolguard serve``
CLI command.
"""

from __future__ import annotations

import asyncio
import logging
import shlex
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from toolguard._guard import Guard
from toolguard.ledger import Ledger
from toolguard.protocols import ApprovalBroker

logger = logging.getLogger(__name__)


async def run_serve(
    *,
    upstream_spec: str,
    policy_spec: str = "builtin",
    approver: ApprovalBroker | None = None,
    ledger_path: str = "./decisions.ldg",
) -> None:
    """Run the ToolGuard MCP proxy server.

    Parameters
    ----------
    upstream_spec:
        Either a shell command (e.g. ``"python3 upstream_server.py"``)
        or a streamable HTTP URL (e.g. ``"http://localhost:8000/mcp"``).
    policy_spec:
        Policy engine spec (``"builtin"`` or ``"rego:<path>"``).
    approver:
        Approval broker instance.  Defaults to ``AutoDeny()`` (fail-closed).
    ledger_path:
        Path to the append-only decision ledger.
    """
    # Import CLI helpers to resolve policy
    from toolguard.cli import _resolve_policy

    policy = _resolve_policy(policy_spec)

    if approver is None:
        from toolguard.auto_deny import AutoDeny
        approver = AutoDeny()

    guard = Guard(policy=policy, approver=approver, ledger=Ledger(ledger_path))

    # Determine transport: URL → streamable HTTP; else → stdio command
    parsed = urlparse(upstream_spec)
    if parsed.scheme in ("http", "https"):
        await _serve_http(guard, upstream_spec)
    else:
        await _serve_stdio(guard, upstream_spec)


async def _serve_stdio(guard: Guard, upstream_cmd: str) -> None:
    """Run the proxy with an upstream stdio MCP server."""
    try:
        from mcp import ClientSession
        from mcp.client.stdio import stdio_client, StdioServerParameters
        from mcp.server.stdio import stdio_server
    except ImportError:
        raise ImportError(
            "The `mcp` package is required for `toolguard serve`. "
            "Install with: pip install toolguard[mcp] or pip install mcp"
        )

    from toolguard.mcp.proxy import ProxyServer

    # Parse the upstream command
    parts = shlex.split(upstream_cmd)
    cmd = parts[0]
    cmd_args = parts[1:] if len(parts) > 1 else []

    logger.info("ToolGuard proxy starting — upstream: %s", upstream_cmd)
    print(f"ToolGuard proxy — upstream: {upstream_cmd}", file=sys.stderr)

    up = StdioServerParameters(command=cmd, args=cmd_args)
    async with stdio_client(up) as (ur, uw):
        async with ClientSession(ur, uw) as upstream:
            await upstream.initialize()

            proxy = ProxyServer(upstream, guard)
            server = proxy.create_server()

            async with stdio_server() as (cr, cw):
                await server.run(
                    cr, cw, server.create_initialization_options(),
                    raise_exceptions=False,
                )


async def _serve_http(guard: Guard, upstream_url: str) -> None:
    """Run the proxy with an upstream streamable HTTP MCP server."""
    try:
        from mcp import ClientSession
        from mcp.client.streamable_http import streamablehttp_client
        from mcp.server.stdio import stdio_server
    except ImportError:
        raise ImportError(
            "The `mcp` package is required for `toolguard serve`. "
            "Install with: pip install toolguard[mcp] or pip install mcp"
        )

    from toolguard.mcp.proxy import ProxyServer

    logger.info("ToolGuard proxy starting — upstream HTTP: %s", upstream_url)
    print(f"ToolGuard proxy — upstream HTTP: {upstream_url}", file=sys.stderr)

    async with streamablehttp_client(upstream_url) as (ur, uw, _):
        async with ClientSession(ur, uw) as upstream:
            await upstream.initialize()

            proxy = ProxyServer(upstream, guard)
            server = proxy.create_server()

            async with stdio_server() as (cr, cw):
                await server.run(
                    cr, cw, server.create_initialization_options(),
                    raise_exceptions=False,
                )

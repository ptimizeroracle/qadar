"""MCP proxy sidecar — intercepts tools/call, forwards on ALLOW.

``ProxyServer`` is a deep module: the caller injects an upstream
``ClientSession`` and a ``Guard``, and receives back a configured MCP
``Server``.  The caller owns the transport — the proxy has no
knowledge of stdio, HTTP, or memory streams.  This keeps the module
transport-agnostic and makes integration testing trivial (wire memory
streams, same as the MCP SDK's own test infrastructure).

Design (Ousterhout APoSD):
    - Simple interface: ``ProxyServer(upstream, guard).create_server()``.
    - Hidden complexity: guard evaluation, upstream forwarding,
      passthrough handlers for tools/list/resources, the approval
      path.  All invisible to the caller.
    - No risk logic in this file — it only marshals MCP messages
      between client, guard, and upstream.
"""

from __future__ import annotations

import logging

from mcp import ClientSession, types
from mcp.server.lowlevel.server import Server

from toolguard._decision import DecisionAction
from toolguard._guard import Guard

logger = logging.getLogger(__name__)


class ProxyServer:
    """MCP proxy that intercepts every ``tools/call``.

    For each incoming tool-call the proxy:

    1. Evaluates the call through ``guard.evaluate()``.
    2. On DENY or REQUIRE_APPROVAL: returns an MCP ``CallToolResult``
       with ``isError=True`` — the upstream server is NEVER contacted.
    3. On ALLOW: forwards the call to the upstream ``ClientSession``
       and relays the response to the client unchanged.

    ``initialize``, ``tools/list``, ``resources/list``, and
    ``prompts/list`` are passed through to the upstream without
    inspection.

    Usage::

        upstream_params = StdioServerParameters(command="python", args=["server.py"])
        async with stdio_client(upstream_params) as (read, write):
            async with ClientSession(read, write) as upstream:
                await upstream.initialize()

                guard = Guard()
                proxy = ProxyServer(upstream, guard)
                server = proxy.create_server()

                async with stdio_server() as (cr, cw):
                    await server.run(cr, cw, server.create_initialization_options())
    """

    def __init__(self, upstream: ClientSession, guard: Guard) -> None:
        """Wrap an upstream session in a governance proxy.

        Parameters
        ----------
        upstream:
            An initialized ``ClientSession`` connected to the upstream
            MCP server.  The proxy holds a reference — the caller is
            responsible for the session's lifecycle.
        guard:
            A ``Guard`` instance that evaluates every tool-call through
            the full governance pipeline (normalize → classify →
            policy → ledger).  The proxy only asks; it never
            classifies or enforces policy itself.
        """
        self._upstream = upstream
        self._guard = guard

    # ------------------------------------------------------------------
    # Public
    # ------------------------------------------------------------------

    def create_server(self) -> Server:
        """Create a configured MCP ``Server`` that proxies to upstream.

        The returned server has ``call_tool`` and ``list_tools``
        handlers wired.  The caller must invoke ``server.run(...)``
        on the transport of their choice (stdio, memory streams, etc.).

        Returns
        -------
        Server
            A configured ``mcp.server.lowlevel.Server`` instance ready
            to accept client connections.
        """
        server = Server("toolguard-proxy")

        # ── tools/list — passthrough ──────────────────────────

        @server.list_tools()
        async def list_tools() -> list[types.Tool]:
            result = await self._upstream.list_tools()
            return list(result.tools)

        # ── tools/call — interceptor ──────────────────────────

        @server.call_tool()
        async def call_tool(
            name: str,
            arguments: dict,
        ) -> types.CallToolResult | list[types.ContentBlock]:
            decision = await self._guard.evaluate({"tool": name, "arguments": arguments})

            action = decision.action

            if action in (DecisionAction.DENY,):
                return types.CallToolResult(
                    isError=True,
                    content=[
                        types.TextContent(
                            type="text",
                            text=f"ToolGuard DENY: {decision.reason}",
                        )
                    ],
                )

            if action == DecisionAction.REQUIRE_APPROVAL:
                return types.CallToolResult(
                    isError=True,
                    content=[
                        types.TextContent(
                            type="text",
                            text=(f"ToolGuard REQUIRE_APPROVAL: {decision.reason}"),
                        )
                    ],
                )

            # ALLOW — forward to upstream
            result = await self._upstream.call_tool(
                name=name,
                arguments=arguments,
            )
            # Return the full CallToolResult so structuredContent
            # (outputSchema) is preserved for the downstream client.
            # Returning just result.content strips structuredContent
            # and triggers outputSchema validation errors in MCP SDK
            # versions that support structured output.
            return result

        return server

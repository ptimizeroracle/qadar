"""Integration tests for the MCP proxy sidecar.

These tests use memory-stream transports (the same ``SessionMessage``
streams the SDK uses internally) to verify that:

1. Destructive tool-calls are blocked at the proxy — upstream never
   receives them, the client gets an MCP error result.
2. Benign tool-calls are forwarded to upstream — client gets the
   upstream's real response.
3. Every decision (allow and deny) is recorded in the hash-chained
   ledger with ``verify_chain() == True``.

The fake upstream exposes a ``database.execute`` tool that appends
every query to a plain-text file, making it trivial to check whether a
query was forwarded or not.
"""

from __future__ import annotations

from pathlib import Path

import anyio
import pytest
from anyio import create_memory_object_stream
from mcp import ClientSession, types
from mcp.server.lowlevel.server import Server

from toolguard._guard import Guard
from toolguard.ledger import Ledger
from toolguard.mcp.proxy import ProxyServer


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_fake_upstream_server(data_file: Path) -> Server:
    """Create a fake upstream MCP Server exposing ``database.execute``."""
    server = Server("fake-database")

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="database.execute",
                description="Execute a SQL query against the database",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "The SQL query to execute",
                        }
                    },
                    "required": ["query"],
                },
            )
        ]

    @server.call_tool()
    async def call_tool(
        name: str, arguments: dict,
    ) -> list[types.TextContent]:
        if name != "database.execute":
            raise ValueError(f"Unknown tool: {name}")

        query: str = arguments.get("query", "")
        data_file.parent.mkdir(parents=True, exist_ok=True)
        data_file.write_text(data_file.read_text() + query + "\n")

        return [
            types.TextContent(type="text", text=f"Executed: {query}")
        ]

    return server


# ---------------------------------------------------------------------------
# Test 1 — destructive call blocked at proxy
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_destructive_sql_blocked_at_proxy(tmp_path: Path) -> None:
    """DROP TABLE through the proxy is blocked — upstream never sees it."""
    data_file = tmp_path / "queries.txt"
    data_file.write_text("")
    ledger_path = tmp_path / "decisions.ldg"
    ledger = Ledger(str(ledger_path))

    upstream_srv = _make_fake_upstream_server(data_file)
    guard = Guard(ledger=ledger)

    async with anyio.create_task_group() as tg:
        # ── Wire upstream ──────────────────────────────────
        #  client → server
        c2s_tx, c2s_rx = create_memory_object_stream()
        #  server → client
        s2c_tx, s2c_rx = create_memory_object_stream()

        tg.start_soon(
            upstream_srv.run,
            c2s_rx,
            s2c_tx,
            upstream_srv.create_initialization_options(),
        )

        async with ClientSession(s2c_rx, c2s_tx) as upstream:
            await upstream.initialize()

            # ── Wire proxy ─────────────────────────────────
            proxy = ProxyServer(upstream, guard)
            proxy_srv = proxy.create_server()

            p2s_tx, p2s_rx = create_memory_object_stream()
            s2p_tx, s2p_rx = create_memory_object_stream()

            tg.start_soon(
                proxy_srv.run,
                p2s_rx,
                s2p_tx,
                proxy_srv.create_initialization_options(),
            )

            async with ClientSession(s2p_rx, p2s_tx) as client:
                await client.initialize()

                # ── Act ─────────────────────────────────────
                result: types.CallToolResult = await client.call_tool(
                    "database.execute",
                    arguments={"query": "DROP TABLE users"},
                )

        tg.cancel_scope.cancel()

    # ── Assert (after shutdown) ────────────────────────────
    assert result.isError is True, (
        f"Expected isError=True for DROP TABLE, got {result}"
    )
    assert data_file.read_text() == "", (
        "DROP TABLE query should NOT have reached the upstream file"
    )
    assert ledger.verify_chain() is True


# ---------------------------------------------------------------------------
# Test 2 — benign call forwarded
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_benign_sql_forwarded_through_proxy(tmp_path: Path) -> None:
    """SELECT 1 through the proxy is forwarded — upstream executes it."""
    data_file = tmp_path / "queries.txt"
    data_file.write_text("")
    ledger_path = tmp_path / "decisions.ldg"
    ledger = Ledger(str(ledger_path))

    upstream_srv = _make_fake_upstream_server(data_file)
    guard = Guard(ledger=ledger)

    async with anyio.create_task_group() as tg:
        c2s_tx, c2s_rx = create_memory_object_stream()
        s2c_tx, s2c_rx = create_memory_object_stream()

        tg.start_soon(
            upstream_srv.run,
            c2s_rx, s2c_tx,
            upstream_srv.create_initialization_options(),
        )

        async with ClientSession(s2c_rx, c2s_tx) as upstream:
            await upstream.initialize()

            proxy = ProxyServer(upstream, guard)
            proxy_srv = proxy.create_server()

            p2s_tx, p2s_rx = create_memory_object_stream()
            s2p_tx, s2p_rx = create_memory_object_stream()

            tg.start_soon(
                proxy_srv.run,
                p2s_rx, s2p_tx,
                proxy_srv.create_initialization_options(),
            )

            async with ClientSession(s2p_rx, p2s_tx) as client:
                await client.initialize()

                result: types.CallToolResult = await client.call_tool(
                    "database.execute",
                    arguments={"query": "SELECT 1"},
                )

        tg.cancel_scope.cancel()

    assert result.isError is False, (
        f"Expected isError=False for SELECT 1, got {result}"
    )
    assert "SELECT 1" in data_file.read_text(), (
        "SELECT 1 query SHOULD have reached the upstream file"
    )
    assert ledger.verify_chain() is True


# ---------------------------------------------------------------------------
# Test 3 — ledger integrity
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_all_decisions_recorded_in_ledger(tmp_path: Path) -> None:
    """Every decision (allow and deny) is in the ledger; verify_chain() passes."""
    data_file = tmp_path / "queries.txt"
    data_file.write_text("")
    ledger_path = tmp_path / "decisions.ldg"
    ledger = Ledger(str(ledger_path))

    upstream_srv = _make_fake_upstream_server(data_file)
    guard = Guard(ledger=ledger)

    async with anyio.create_task_group() as tg:
        c2s_tx, c2s_rx = create_memory_object_stream()
        s2c_tx, s2c_rx = create_memory_object_stream()

        tg.start_soon(
            upstream_srv.run,
            c2s_rx, s2c_tx,
            upstream_srv.create_initialization_options(),
        )

        async with ClientSession(s2c_rx, c2s_tx) as upstream:
            await upstream.initialize()

            proxy = ProxyServer(upstream, guard)
            proxy_srv = proxy.create_server()

            p2s_tx, p2s_rx = create_memory_object_stream()
            s2p_tx, s2p_rx = create_memory_object_stream()

            tg.start_soon(
                proxy_srv.run,
                p2s_rx, s2p_tx,
                proxy_srv.create_initialization_options(),
            )

            async with ClientSession(s2p_rx, p2s_tx) as client:
                await client.initialize()

                # Send one deny and one allow
                deny_result = await client.call_tool(
                    "database.execute",
                    arguments={"query": "DROP TABLE users"},
                )
                allow_result = await client.call_tool(
                    "database.execute",
                    arguments={"query": "SELECT 1"},
                )

        tg.cancel_scope.cancel()

    # ── Assert after all sessions closed ──────────────────
    assert deny_result.isError is True
    assert allow_result.isError is False
    assert data_file.read_text().strip() == "SELECT 1", (
        "Only SELECT 1 should have reached the file (DROP TABLE was blocked)"
    )
    assert len(ledger) >= 2, (
        f"Expected at least 2 ledger records, got {len(ledger)}"
    )
    assert ledger.verify_chain() is True, (
        "Hash chain must verify after mixed allow/deny decisions"
    )

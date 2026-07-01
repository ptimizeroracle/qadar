"""Fake upstream MCP server — exposes a ``database.execute`` tool.

This server appends every executed query to a plain-text file on disk,
making it trivial for integration tests to verify whether a query was
forwarded (file changed) or blocked (file unchanged).

Usage (stdio transport)::

    python3 _fake_upstream.py /tmp/queries.txt

The file path is the single positional argument.
"""

from __future__ import annotations

import sys
from pathlib import Path

import anyio
from mcp import types
from mcp.server.lowlevel.server import Server
from mcp.server.stdio import stdio_server


class FakeDatabaseServer:
    """An MCP server that wraps a plain-text file as a database log."""

    def __init__(self, data_file: str) -> None:
        self._data_file = Path(data_file)

    async def run(self) -> None:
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
            name: str, arguments: dict
        ) -> list[types.TextContent]:
            if name != "database.execute":
                raise ValueError(f"Unknown tool: {name}")

            query: str = arguments.get("query", "")
            # Append the query to the data file (one per line)
            self._data_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self._data_file, "a") as f:
                f.write(query + "\n")

            return [
                types.TextContent(
                    type="text", text=f"Executed: {query}"
                )
            ]

        async with stdio_server() as (read_stream, write_stream):
            await server.run(
                read_stream,
                write_stream,
                server.create_initialization_options(),
                raise_exceptions=False,
            )


# ---------------------------------------------------------------------------
# Entry point for subprocess-based testing
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <data-file-path>", file=sys.stderr)
        sys.exit(1)

    server = FakeDatabaseServer(sys.argv[1])
    anyio.run(server.run)

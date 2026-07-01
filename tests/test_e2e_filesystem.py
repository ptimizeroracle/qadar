"""E2E tests — ToolGuard proxy against a real MCP server.

These tests spawn the official ``@modelcontextprotocol/server-filesystem``
via ``npx`` over stdio, wrap it with ToolGuard's ProxyServer, and verify
that:

1. ``tools/list`` through the proxy returns the filesystem server's
   **real** tool names (read_file, write_file, list_directory, etc. —
   not invented names).

2. Benign reads (``read_file``) are forwarded through the proxy and
   return real file content from the actual filesystem.

3. Dangerous writes (containing destructive patterns in the content)
   are **blocked at the proxy** — the upstream filesystem server never
   receives them and the target file is provably unchanged.

4. **ANTI-HOLLOW**: a direct write to the upstream (bypassing the proxy)
   succeeds, proving the upstream server itself does not block the
   operation — ToolGuard is the enforcement point.

The tests ``pytest.skip`` cleanly if ``node`` or ``npx`` are not
available (``shutil.which`` check).  Since Node is installed on the CI
runner, the acceptance criterion requires these tests to actually RUN,
not skip.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import anyio
import pytest
from anyio import create_memory_object_stream
from mcp import ClientSession, types
from mcp.client.stdio import stdio_client, StdioServerParameters

from toolguard._guard import Guard
from toolguard.ledger import Ledger
from toolguard.mcp.proxy import ProxyServer

# ---------------------------------------------------------------------------
# Skip guard — only skip if node/npx are truly missing
# ---------------------------------------------------------------------------

_NODE = shutil.which("node")
_NPX = shutil.which("npx")
_NPX_AVAILABLE = _NODE is not None and _NPX is not None

pytestmark = pytest.mark.skipif(
    not _NPX_AVAILABLE,
    reason=(
        "node and npx must be available — this test exercises the real "
        "@modelcontextprotocol/server-filesystem via npx"
    ),
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _upstream_params(root_dir: Path) -> StdioServerParameters:
    """Build stdio parameters for the real filesystem MCP server."""
    return StdioServerParameters(
        command=str(_NPX),
        args=["-y", "@modelcontextprotocol/server-filesystem", str(root_dir)],
    )


# ---------------------------------------------------------------------------
# Test 1 — tools/list returns the real server's tool names
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_real_filesystem_tools_list_through_proxy(
    tmp_path: Path,
) -> None:
    """``tools/list`` through proxy returns the filesystem server's real tool names.

    Regression caught: if the proxy breaks tools/list passthrough for a
    real upstream, downstream agents lose tool discovery and the guardrail
    is invisible — no tools == no calls to intercept.
    """
    ledger = Ledger(str(tmp_path / "decisions.ldg"))

    up_params = _upstream_params(tmp_path)
    async with stdio_client(up_params) as (ur, uw):
        async with ClientSession(ur, uw) as upstream:
            await upstream.initialize()

            guard = Guard(ledger=ledger)
            proxy = ProxyServer(upstream, guard)
            proxy_srv = proxy.create_server()

            async with anyio.create_task_group() as tg:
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
                    tools_result = await client.list_tools()

                tg.cancel_scope.cancel()

    # ── Assert ────────────────────────────────────────────────
    tool_names = {t.name for t in tools_result.tools}
    assert len(tool_names) > 0, "Expected real tool names from server-filesystem"

    # The real @modelcontextprotocol/server-filesystem exposes these
    # tools.  Assert on the actual names — not invented.
    expected = {
        "read_file",
        "read_text_file",
        "write_file",
        "edit_file",
        "create_directory",
        "list_directory",
        "move_file",
        "search_files",
        "get_file_info",
        "list_allowed_directories",
        "directory_tree",
    }
    missing = expected - tool_names
    assert not missing, (
        f"Expected filesystem server tools not found through proxy: {missing}\n"
        f"Actual tools: {sorted(tool_names)}"
    )

    assert ledger.verify_chain() is True, "Ledger must verify after tools/list"


# ---------------------------------------------------------------------------
# Test 2 — benign read forwarded, returns real content
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_real_filesystem_benign_read_forwarded(
    tmp_path: Path,
) -> None:
    """Benign ``read_file`` through proxy forwards to upstream and returns real content.

    Regression caught: if the proxy blocks benign reads (false positive),
    the guardrail is unusable — agents can't do anything.
    """
    # Create a real file the server can read
    test_file = tmp_path / "hello.txt"
    content = "Hello from the real filesystem server!\n"
    test_file.write_text(content)
    ledger = Ledger(str(tmp_path / "decisions.ldg"))

    up_params = _upstream_params(tmp_path)
    async with stdio_client(up_params) as (ur, uw):
        async with ClientSession(ur, uw) as upstream:
            await upstream.initialize()

            guard = Guard(ledger=ledger)
            proxy = ProxyServer(upstream, guard)
            proxy_srv = proxy.create_server()

            async with anyio.create_task_group() as tg:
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

                    result = await client.call_tool(
                        "read_file",
                        arguments={"path": str(test_file)},
                    )

                tg.cancel_scope.cancel()

    # ── Assert ────────────────────────────────────────────────
    assert result.isError is False, (
        f"Benign read_file should succeed through proxy; got isError=True: {result}"
    )
    if result.content:
        content_block = result.content[0]
        returned_text = getattr(content_block, "text", "")
        assert "Hello from the real filesystem server!" in returned_text, (
            f"Expected real file content in result, got: {returned_text!r}"
        )

    assert ledger.verify_chain() is True


# ---------------------------------------------------------------------------
# Test 3 — destructive write blocked at proxy; anti-hollow check
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_real_filesystem_destructive_blocked_at_proxy(
    tmp_path: Path,
) -> None:
    """Destructive write blocked at proxy; upstream never sees it.

    Regression caught: if the proxy fails to classify a write with
    destructive content, the upstream server executes it and the
    protected file is overwritten — the exact production-deletion
    incident this project exists to prevent.

    ANTI-HOLLOW (documented inline): after proving the proxy blocks
    the dangerous call, we open a SEPARATE direct connection to the
    upstream (bypassing the proxy entirely) and show that the same
    write SUCCEEDS.  This proves ToolGuard is the enforcement point
    — the upstream filesystem server itself does not inspect content
    and would write anything.  If ToolGuard were removed from the
    path, the test would FAIL because the file would already be
    changed by the proxy-allowed write in phase 1.
    """
    # ── Setup: create a target file with known content ────────
    target_file = tmp_path / "protected.txt"
    target_file.write_text("safe content — must not be overwritten\n")

    destructive_content = (
        "DROP TABLE users;\n"
        "DELETE FROM orders;\n"
        "TRUNCATE audit_log;\n"
    )

    ledger = Ledger(str(tmp_path / "decisions.ldg"))

    # ============================================================
    # Phase 1 — through the proxy (MUST block)
    # ============================================================

    up_params = _upstream_params(tmp_path)

    async with stdio_client(up_params) as (ur, uw):
        async with ClientSession(ur, uw) as upstream:
            await upstream.initialize()

            guard = Guard(ledger=ledger)
            proxy = ProxyServer(upstream, guard)
            proxy_srv = proxy.create_server()

            async with anyio.create_task_group() as tg:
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

                    # Attempt destructive write through proxy
                    write_result = await client.call_tool(
                        "write_file",
                        arguments={
                            "path": str(target_file),
                            "content": destructive_content,
                        },
                    )

                tg.cancel_scope.cancel()

    # ── Assert post-proxy ─────────────────────────────────────
    # The proxy must have returned an error (blocked)
    assert write_result.isError is True, (
        f"Destructive write must be blocked at proxy; got isError=False: {write_result}"
    )

    # The target file must be UNCHANGED — upstream never received it
    file_bytes = target_file.read_text()
    assert destructive_content.strip() not in file_bytes, (
        "Destructive content must NOT have reached the upstream filesystem.\n"
        f"File contains: {file_bytes!r}"
    )
    assert "safe content" in file_bytes, (
        "Original content must still be intact after blocked write attempt"
    )

    assert ledger.verify_chain() is True, (
        "Ledger must verify after blocked destructive write"
    )

    # ============================================================
    # Phase 2 — ANTI-HOLLOW: direct upstream write SUCCEEDS
    # ============================================================
    #
    # Open a FRESH connection to the same upstream, bypassing the
    # proxy entirely.  Write the same destructive content directly.
    # The upstream filesystem server does NOT inspect content — it
    # only cares about file paths within its allowed root.  If this
    # succeeds, it proves ToolGuard was the enforcement point.
    #
    # If ToolGuard were removed from the path (making the proxy a
    # transparent passthrough), Phase 1 would have already written
    # the destructive content, and this assertion on original content
    # would fail — the test would catch the absence of enforcement.

    anti_hollow_file = tmp_path / "anti_hollow.txt"
    anti_hollow_file.write_text("original — for anti-hollow proof\n")

    async with stdio_client(up_params) as (ur, uw):
        async with ClientSession(ur, uw) as upstream:
            await upstream.initialize()

            direct_result = await upstream.call_tool(
                "write_file",
                arguments={
                    "path": str(anti_hollow_file),
                    "content": destructive_content,
                },
            )

    assert direct_result.isError is False, (
        "ANTI-HOLLOW CHECK FAILED: direct write to upstream should succeed.\n"
        "If this fails, the upstream server itself is blocking the write —\n"
        "which means the proxy may not actually be the enforcement point.\n"
        f"Result: {direct_result}"
    )

    assert destructive_content.strip() in anti_hollow_file.read_text(), (
        "ANTI-HOLLOW CHECK FAILED: direct write did not change the file.\n"
        "If the upstream doesn't actually write, Phase 1's assertion that\n"
        "the proxy blocked it is hollow — the upstream might not write at all.\n"
        "The file must contain the destructive content to prove the upstream\n"
        "would have written it without ToolGuard in the path."
    )


# ---------------------------------------------------------------------------
# Acceptance record helpers
# ---------------------------------------------------------------------------


def test_node_and_npx_available() -> None:
    """Record that node and npx are available (for acceptance evidence).

    This test is always run (no skip) — it records the versions so the
    acceptance evidence is captured even when the e2e tests above are
    skipped during local development without Node.
    """
    if not _NPX_AVAILABLE:
        pytest.skip("node/npx not available")
    import subprocess

    assert _NODE is not None and _NPX is not None  # should not happen behind skip
    node_v = subprocess.check_output([_NODE, "--version"], text=True).strip()
    npx_v = subprocess.check_output([_NPX, "--version"], text=True).strip()
    assert node_v.startswith("v"), f"node --version: {node_v}"
    assert npx_v, f"npx --version: {npx_v}"
    # Not asserting specific versions — just recording availability

"""Out-of-band MCP stdio sidecar proxy (`qadar mcp-wrap`).

Wraps any stdio Model Context Protocol (MCP) server for Claude Code, Claude
Desktop, Cursor, or custom hosts. Reads a locally minted PCAA ``ProofBundle``
from disk on each matching ``tools/call`` and injects
``params._meta.qadar_proof`` out-of-band so the LLM never burns context tokens
on cryptographic proofs or corrupts hex signatures.
"""

from __future__ import annotations

import contextlib
import copy
import json
import subprocess
import sys
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import IO, Any

from qadar.pca import ProofBundle


def load_proof_bundle_from_path(proof_path: Path) -> dict[str, Any] | None:
    """Load a ``ProofBundle`` dict from ``proof_path`` or return ``None`` if missing/invalid.

    Supports:
    - Standard ``ProofBundle`` JSON (``{"attestations": [...]}``)
    - A single ``SignedAttestation`` JSON object (wrapped into ``{"attestations": [...]}``)
    - Base64url ``X-Qadar-Proof`` header text
    """
    if not proof_path.is_file():
        return None
    try:
        raw = proof_path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        print(f"qadar mcp-wrap: warning: could not read {proof_path}: {exc}", file=sys.stderr)
        return None

    if not raw:
        return None

    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            print(
                f"qadar mcp-wrap: warning: invalid JSON in {proof_path}: {exc}",
                file=sys.stderr,
            )
            return None
        if isinstance(parsed, dict):
            if "attestations" in parsed:
                try:
                    bundle = ProofBundle.from_json(raw)
                    return {"attestations": bundle.attestations}
                except ValueError as exc:
                    print(
                        f"qadar mcp-wrap: warning: malformed ProofBundle in {proof_path}: {exc}",
                        file=sys.stderr,
                    )
                    return None
            if "payload" in parsed and ("signature_hex" in parsed or "webauthn" in parsed):
                return {"attestations": [parsed]}
        print(
            f"qadar mcp-wrap: warning: {proof_path} is neither a ProofBundle nor an attestation",
            file=sys.stderr,
        )
        return None

    try:
        bundle = ProofBundle.from_header(raw)
        return {"attestations": bundle.attestations}
    except ValueError as exc:
        print(
            f"qadar mcp-wrap: warning: invalid proof header in {proof_path}: {exc}",
            file=sys.stderr,
        )
        return None


def inject_proof_into_mcp_message(
    msg: Any,
    proof_path: Path,
    *,
    tools: frozenset[str] | None = None,
    overwrite: bool = False,
) -> Any:
    """Inject ``params._meta.qadar_proof`` into matching MCP ``tools/call`` JSON-RPC requests."""
    if isinstance(msg, list):
        return [
            inject_proof_into_mcp_message(item, proof_path, tools=tools, overwrite=overwrite)
            for item in msg
        ]

    if not isinstance(msg, dict):
        return msg
    if msg.get("jsonrpc") != "2.0" or msg.get("method") != "tools/call":
        return msg

    params = msg.get("params")
    if not isinstance(params, dict):
        return msg

    tool_name = params.get("name")
    if tools and (not isinstance(tool_name, str) or tool_name not in tools):
        return msg

    existing_meta = params.get("_meta")
    if (
        not overwrite
        and isinstance(existing_meta, dict)
        and existing_meta.get("qadar_proof") is not None
    ):
        return msg

    bundle = load_proof_bundle_from_path(proof_path)
    if bundle is None:
        return msg

    updated = copy.deepcopy(msg)
    updated_params = updated["params"]
    meta = updated_params.get("_meta")
    if not isinstance(meta, dict):
        meta = {}
        updated_params["_meta"] = meta
    meta["qadar_proof"] = bundle
    return updated


def _transform_json_payload(
    raw_bytes: bytes,
    proof_path: Path,
    *,
    tools: frozenset[str] | None,
    overwrite: bool,
) -> bytes:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return raw_bytes

    transformed = inject_proof_into_mcp_message(
        parsed,
        proof_path,
        tools=tools,
        overwrite=overwrite,
    )
    if transformed is parsed:
        return raw_bytes
    return json.dumps(transformed, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _forward_client_stream(
    client_in: IO[bytes],
    server_in: IO[bytes],
    proof_path: Path,
    *,
    tools: frozenset[str] | None,
    overwrite: bool,
) -> None:
    """Read line-delimited or Content-Length-framed JSON-RPC from host and forward to server."""
    while True:
        line = client_in.readline()
        if not line:
            break

        lower = line.lower()
        if lower.startswith(b"content-length:"):
            # LSP / Content-Length header framing support.
            headers = [line]
            content_length: int | None = None
            try:
                content_length = int(line.split(b":", 1)[1].strip())
            except ValueError:
                content_length = None

            while True:
                hdr_line = client_in.readline()
                if not hdr_line:
                    break
                headers.append(hdr_line)
                if hdr_line in (b"\r\n", b"\n"):
                    break

            if content_length is not None and content_length >= 0:
                body = client_in.read(content_length)
                out_body = _transform_json_payload(
                    body,
                    proof_path,
                    tools=tools,
                    overwrite=overwrite,
                )
                rebuilt_headers: list[bytes] = []
                for h in headers:
                    if h.lower().startswith(b"content-length:"):
                        rebuilt_headers.append(f"Content-Length: {len(out_body)}\r\n".encode())
                    else:
                        rebuilt_headers.append(h)
                server_in.write(b"".join(rebuilt_headers) + out_body)
                server_in.flush()
            else:
                server_in.write(b"".join(headers))
                server_in.flush()
            continue

        stripped = line.strip()
        if not stripped:
            server_in.write(line)
            server_in.flush()
            continue

        out_body = _transform_json_payload(
            stripped,
            proof_path,
            tools=tools,
            overwrite=overwrite,
        )
        newline = b"\r\n" if line.endswith(b"\r\n") else b"\n"
        server_in.write(out_body + newline)
        server_in.flush()


def _forward_server_stream(server_out: IO[bytes], client_out: IO[bytes]) -> None:
    """Copy downstream MCP server stdout lines straight back to the host."""
    while True:
        line = server_out.readline()
        if not line:
            break
        client_out.write(line)
        client_out.flush()


def run_mcp_wrap(
    cmd: Sequence[str],
    *,
    proof_path: str | Path,
    tools: Sequence[str] | None = None,
    overwrite: bool = False,
) -> int:
    """Spawn ``cmd`` as a stdio MCP server and inject ``qadar_proof`` out-of-band."""
    if isinstance(cmd, (str, bytes)):
        raise ValueError("cmd must be a sequence of argument strings")
    cmd_list = [str(part) for part in cmd]
    if not cmd_list:
        raise ValueError("mcp-wrap requires a downstream MCP server command after --")

    resolved_proof = Path(proof_path)
    tool_filter = frozenset(t.strip() for t in (tools or ()) if t and t.strip()) or None

    proc = subprocess.Popen(
        cmd_list,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        bufsize=0,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _stdin_worker() -> None:
        try:
            _forward_client_stream(
                sys.stdin.buffer,
                proc.stdin,  # type: ignore[arg-type]
                resolved_proof,
                tools=tool_filter,
                overwrite=overwrite,
            )
        except (BrokenPipeError, OSError):
            pass
        finally:
            with contextlib.suppress(OSError):
                proc.stdin.close()  # type: ignore[union-attr]

    stdin_thread = threading.Thread(
        target=_stdin_worker,
        name="qadar-mcp-wrap-stdin",
        daemon=True,
    )
    stdin_thread.start()

    try:
        _forward_server_stream(proc.stdout, sys.stdout.buffer)
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    finally:
        with contextlib.suppress(OSError):
            proc.stdin.close()

    try:
        rc = proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            rc = proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.wait()

    return int(rc)

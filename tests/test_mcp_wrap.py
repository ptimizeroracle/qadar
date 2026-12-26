"""Tests for `qadar mcp-wrap` out-of-band MCP sidecar proxy."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from qadar import AttestationIssuer, ProofBundle
from qadar.mcp_wrap import (
    _forward_client_stream,
    inject_proof_into_mcp_message,
    load_proof_bundle_from_path,
)

NOW = 1_765_000_000
REPO_ROOT = Path(__file__).resolve().parent.parent


def _sample_bundle(nonce: str = "n-wrap-1") -> ProofBundle:
    ci = AttestationIssuer.generate("ci-runner")
    return ProofBundle(
        [
            ci.attest(
                predicate="tests_passed",
                entity_key="payments",
                state_hash="sha:bbb222",
                run_id="r-wrap",
                seq=1,
                exp=NOW + 3600,
                nonce=nonce,
            )
        ]
    )


class TestMcpWrapUnit:
    def test_load_proof_bundle_formats_and_fail_closed(self, tmp_path: Path) -> None:
        bundle = _sample_bundle()

        # Missing file -> None
        assert load_proof_bundle_from_path(tmp_path / "missing.json") is None

        # Standard ProofBundle JSON
        p_bundle = tmp_path / "bundle.json"
        p_bundle.write_text(bundle.to_json(), encoding="utf-8")
        assert load_proof_bundle_from_path(p_bundle) == {"attestations": bundle.attestations}

        # Single SignedAttestation JSON object -> wrapped into ProofBundle
        p_single = tmp_path / "single.json"
        p_single.write_text(json.dumps(bundle.attestations[0]), encoding="utf-8")
        assert load_proof_bundle_from_path(p_single) == {"attestations": bundle.attestations}

        # Base64url X-Qadar-Proof header file
        p_hdr = tmp_path / "header.txt"
        p_hdr.write_text(bundle.to_header(), encoding="utf-8")
        assert load_proof_bundle_from_path(p_hdr) == {"attestations": bundle.attestations}

        # Corrupt JSON -> None (never raises)
        p_bad = tmp_path / "corrupt.json"
        p_bad.write_text("{not valid json", encoding="utf-8")
        assert load_proof_bundle_from_path(p_bad) is None

    def test_inject_proof_tool_filter_overwrite_and_batch(self, tmp_path: Path) -> None:
        bundle = _sample_bundle()
        proof_path = tmp_path / "proof.json"
        proof_path.write_text(bundle.to_json(), encoding="utf-8")

        # Non-tools/call passes through unchanged
        list_msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        assert inject_proof_into_mcp_message(list_msg, proof_path) is list_msg

        # Tool filter skips non-matching tool
        read_msg = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "README.md"}},
        }
        assert (
            inject_proof_into_mcp_message(read_msg, proof_path, tools=frozenset({"deploy.prod"}))
            is read_msg
        )

        # Matching tool receives params._meta.qadar_proof
        deploy_msg = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "deploy.prod", "arguments": {"service": "payments"}},
        }
        injected = inject_proof_into_mcp_message(
            deploy_msg, proof_path, tools=frozenset({"deploy.prod"})
        )
        assert injected["params"]["_meta"]["qadar_proof"] == {"attestations": bundle.attestations}
        # Original caller dict is not mutated in-place
        assert "_meta" not in deploy_msg["params"]

        # Existing _meta.qadar_proof preserved unless overwrite=True
        existing = {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "deploy.prod",
                "arguments": {},
                "_meta": {"qadar_proof": {"attestations": []}, "trace_id": "t1"},
            },
        }
        preserved = inject_proof_into_mcp_message(existing, proof_path, overwrite=False)
        assert preserved["params"]["_meta"]["qadar_proof"] == {"attestations": []}

        overwritten = inject_proof_into_mcp_message(existing, proof_path, overwrite=True)
        assert overwritten["params"]["_meta"]["qadar_proof"] == {
            "attestations": bundle.attestations
        }
        assert overwritten["params"]["_meta"]["trace_id"] == "t1"

        # JSON-RPC batch array support
        batch_out = inject_proof_into_mcp_message([list_msg, deploy_msg], proof_path)
        assert batch_out[0] == list_msg
        assert batch_out[1]["params"]["_meta"]["qadar_proof"] == {
            "attestations": bundle.attestations
        }

    def test_content_length_framed_stream_injection(self, tmp_path: Path) -> None:
        bundle = _sample_bundle()
        proof_path = tmp_path / "proof.json"
        proof_path.write_text(bundle.to_json(), encoding="utf-8")

        msg = {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "deploy.prod", "arguments": {"service": "payments"}},
        }
        body = json.dumps(msg).encode("utf-8")
        framed = f"Content-Length: {len(body)}\r\n\r\n".encode() + body

        out_buf = io.BytesIO()
        _forward_client_stream(
            io.BytesIO(framed),
            out_buf,
            proof_path,
            tools=frozenset({"deploy.prod"}),
            overwrite=False,
        )
        raw_out = out_buf.getvalue()
        header_part, body_part = raw_out.split(b"\r\n\r\n", 1)
        declared_len = int(header_part.decode("ascii").split(":", 1)[1].strip())
        assert declared_len == len(body_part)
        parsed = json.loads(body_part.decode("utf-8"))
        assert parsed["params"]["_meta"]["qadar_proof"] == {"attestations": bundle.attestations}


class TestMcpWrapLiveE2E:
    def test_live_python_mcp_wrap_with_python_action_guard_server(self, tmp_path: Path) -> None:
        """Live stdio E2E: `qadar mcp-wrap` injects proof.json into a guarded Python MCP server."""
        ci = AttestationIssuer.generate("ci-runner")
        human = AttestationIssuer.generate("human-approver")

        server_script = tmp_path / "mock_mcp_server.py"
        server_script.write_text(
            f"""
import json, sys
from qadar import ActionGuard

guard = ActionGuard(
    trusted_issuers={json.dumps({"ci-runner": ci.public_key_hex, "human-approver": human.public_key_hex})},
    rules="builtin:proof-carrying-deploy",
)

while True:
    raw_line = sys.stdin.readline()
    if not raw_line:
        break
    line = raw_line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "tools/call":
        params = msg["params"]
        meta = params.get("_meta") or {{}}
        proof = meta.get("qadar_proof")
        args = params.get("arguments") or {{}}
        verdict = guard.verify(
            tool=params["name"],
            entity_key=args["service"],
            state_hash=args["commit_sha"],
            proof=proof,
            now_epoch={NOW},
        )
        if proof is None or not verdict.allowed:
            resp = {{
                "jsonrpc": "2.0",
                "id": msg["id"],
                "error": {{
                    "code": -32001,
                    "message": "ProofRejected",
                    "data": {{
                        "missing_proof": proof is None,
                        "rejected": [r.reason for r in verdict.rejected_attestations],
                    }},
                }},
            }}
        else:
            resp = {{
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {{"deployed": True, "accepted": verdict.accepted_attestation_count}},
            }}
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
""",
            encoding="utf-8",
        )

        proof_path = tmp_path / "proof.json"
        bundle = ProofBundle(
            [
                ci.attest(
                    predicate="tests_passed",
                    entity_key="payments",
                    state_hash="sha:live123",
                    run_id="r-live",
                    seq=1,
                    exp=NOW + 600,
                    nonce="live-ci-1",
                ),
                human.attest(
                    predicate="human_approved",
                    entity_key="payments",
                    state_hash="sha:live123",
                    run_id="r-live",
                    seq=2,
                    exp=NOW + 600,
                    nonce="live-hu-1",
                ),
            ]
        )
        proof_path.write_text(bundle.to_json(), encoding="utf-8")

        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "qadar.cli",
                "mcp-wrap",
                "--proof",
                str(proof_path),
                "--tool",
                "deploy.prod",
                "--",
                sys.executable,
                str(server_script),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def rpc(req: dict[str, Any]) -> dict[str, Any]:
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            assert line, "MCP server closed stdout unexpectedly"
            return json.loads(line)

        try:
            # 1. Client sends tools/call with ZERO proof in LLM payload -> mcp-wrap injects -> ALLOWED
            res1 = rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "deploy.prod",
                        "arguments": {"service": "payments", "commit_sha": "sha:live123"},
                    },
                }
            )
            assert res1["result"] == {"deployed": True, "accepted": 2}

            # 2. Replay same proof -> REJECTED (-32001 replay_nonce)
            res2 = rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "deploy.prod",
                        "arguments": {"service": "payments", "commit_sha": "sha:live123"},
                    },
                }
            )
            assert res2["error"]["code"] == -32001
            assert "replay_nonce" in res2["error"]["data"]["rejected"]

            # 3. Remove proof file mid-session -> dynamically reloaded -> missing_proof=True
            proof_path.unlink()
            res3 = rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "deploy.prod",
                        "arguments": {"service": "payments", "commit_sha": "sha:live123"},
                    },
                }
            )
            assert res3["error"]["code"] == -32001
            assert res3["error"]["data"]["missing_proof"] is True
        finally:
            proc.stdin.close()
            proc.wait(timeout=5)

    @pytest.mark.skipif(
        not (REPO_ROOT / "wasm-sdk" / "pkg" / "qadar_core.js").is_file(),
        reason="wasm-sdk/pkg not built in this environment",
    )
    def test_live_python_mcp_wrap_to_node_rust_wasm_receiver_e2e(self, tmp_path: Path) -> None:
        """Cross-runtime E2E: Python `qadar mcp-wrap` -> Node.js Rust-WASM `mcp_receiver.mjs`."""
        ci = AttestationIssuer.generate("ci-runner")
        human = AttestationIssuer.generate("human-approver")

        proof_path = tmp_path / "proof.json"
        bundle = ProofBundle(
            [
                ci.attest(
                    predicate="tests_passed",
                    entity_key="payments",
                    state_hash="sha:wasm777",
                    run_id="r-cross",
                    seq=1,
                    exp=NOW + 600,
                    nonce="cross-ci-1",
                ),
                human.attest(
                    predicate="human_approved",
                    entity_key="payments",
                    state_hash="sha:wasm777",
                    run_id="r-cross",
                    seq=2,
                    exp=NOW + 600,
                    nonce="cross-hu-1",
                ),
            ]
        )
        proof_path.write_text(bundle.to_json(), encoding="utf-8")

        env = os.environ.copy()
        env["QADAR_TRUSTED_ISSUERS"] = json.dumps(
            {"ci-runner": ci.public_key_hex, "human-approver": human.public_key_hex}
        )
        env["QADAR_NOW_EPOCH"] = str(NOW)

        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "qadar.cli",
                "mcp-wrap",
                "--proof",
                str(proof_path),
                "--tool",
                "deploy.prod",
                "--",
                "node",
                str(REPO_ROOT / "wasm-sdk" / "src" / "mcp_receiver.mjs"),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def rpc(req: dict[str, Any]) -> dict[str, Any]:
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            assert line, "WASM MCP receiver closed stdout unexpectedly"
            return json.loads(line)

        try:
            init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert init["result"]["serverInfo"]["name"] == "qadar-wasm-mcp-receiver"

            ok = rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "deploy.prod",
                        "arguments": {"service": "payments", "commit_sha": "sha:wasm777"},
                    },
                }
            )
            assert ok["result"]["structuredContent"]["deployed"] is True
            assert ok["result"]["structuredContent"]["accepted_attestation_count"] == 2

            replay = rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "deploy.prod",
                        "arguments": {"service": "payments", "commit_sha": "sha:wasm777"},
                    },
                }
            )
            assert replay["error"]["code"] == -32001
            assert replay["error"]["data"]["rejected_attestations"][0]["reason"] == "replay_nonce"
        finally:
            proc.stdin.close()
            proc.wait(timeout=5)

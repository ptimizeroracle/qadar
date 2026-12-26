"""Tests for PCAA v0.2 hardening: aud, match_action_hash, max_ttl_secs, atomic batch store, CLI."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from qadar import (
    ActionGuard,
    AttestationIssuer,
    InMemoryNonceStore,
    ProofBundle,
    ProofRejectedError,
    SQLiteNonceStore,
    compile_rules_toml,
    compute_action_hash,
)
from qadar.cli import main as cli_main

NOW = 1_765_000_000


def _sample_p256_spki_b64url() -> str:
    prefix = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
    sec1 = bytes([0x04]) + bytes([0x11] * 32) + bytes([0x22] * 32)
    return base64.urlsafe_b64encode(prefix + sec1).decode("ascii").rstrip("=")


class TestAtomicBatchAndOOfKLookup:
    @pytest.mark.parametrize("kind", ["memory", "sqlite"])
    def test_record_batch_atomic_rollback_on_second_entry_conflict(
        self, kind: str, tmp_path: Path
    ) -> None:
        store: InMemoryNonceStore | SQLiteNonceStore = (
            InMemoryNonceStore() if kind == "memory" else SQLiteNonceStore(tmp_path / "batch.db")
        )
        try:
            # Pre-consume the second nonce.
            assert store.record("human-approver", "n2", exp_epoch=NOW + 600, now_epoch=NOW) is True

            # Attempting an atomic batch [n1, n2] MUST fail on n2 AND roll back n1!
            ok, conflict = store.record_batch(
                [
                    ("ci-runner", "n1", NOW + 600),
                    ("human-approver", "n2", NOW + 600),
                ],
                now_epoch=NOW,
            )
            assert ok is False
            assert conflict == ("human-approver", "n2")
            assert store.contains("ci-runner", "n1", now_epoch=NOW) is False

            # Duplicate within the same batch also rolls back completely.
            ok_dup, conflict_dup = store.record_batch(
                [
                    ("ci-runner", "n3", NOW + 600),
                    ("ci-runner", "n3", NOW + 600),
                ],
                now_epoch=NOW,
            )
            assert ok_dup is False
            assert conflict_dup == ("ci-runner", "n3")
            assert store.contains("ci-runner", "n3", now_epoch=NOW) is False

            # Clean batch commits all entries together.
            ok_clean, conflict_clean = store.record_batch(
                [
                    ("ci-runner", "n1", NOW + 600),
                    ("human-approver", "n4", NOW + 600),
                ],
                now_epoch=NOW,
            )
            assert ok_clean is True
            assert conflict_clean is None
            assert store.contains("ci-runner", "n1", now_epoch=NOW) is True
            assert store.contains("human-approver", "n4", now_epoch=NOW) is True
        finally:
            store.close()

    def test_action_guard_verify_uses_o_of_k_contains_and_never_dumps_all_active(
        self, tmp_path: Path
    ) -> None:
        class SpyStore(SQLiteNonceStore):
            def __init__(self, path: Path) -> None:
                super().__init__(path)
                self.all_active_calls = 0
                self.contains_calls = 0

            def all_active(self, now_epoch: int) -> list[tuple[str, str]]:
                self.all_active_calls += 1
                return super().all_active(now_epoch)

            def contains(self, issuer: str, nonce: str, now_epoch: int) -> bool:
                self.contains_calls += 1
                return super().contains(issuer, nonce, now_epoch)

        approver = AttestationIssuer.generate("human-approver")
        store = SpyStore(tmp_path / "spy.db")
        try:
            # Seed 200 unrelated historical nonces.
            for i in range(200):
                store.record("ci-runner", f"hist-{i}", exp_epoch=NOW + 3600, now_epoch=NOW)

            guard = ActionGuard(
                trusted_issuers={"human-approver": approver.public_key_hex},
                rules="builtin:proof-carrying-refund",
                nonce_store=store,
            )
            action_h = compute_action_hash({"amount_cents": 500, "order_id": "ORD-1"})
            att = approver.attest(
                predicate="human_approved",
                entity_key="ORD-1",
                action_hash=action_h,
                exp=NOW + 300,
                nonce="single-nonce",
            )
            verdict = guard.verify(
                tool="billing.refund",
                entity_key="ORD-1",
                action_hash=action_h,
                proof=ProofBundle([att]),
                now_epoch=NOW,
            )
            assert verdict.allowed is True
            assert store.all_active_calls == 0
            assert store.contains_calls == 1
        finally:
            store.close()


class TestPcaaV02SecurityControls:
    def test_audience_binding_and_max_ttl_and_match_action_hash(self) -> None:
        approver = AttestationIssuer.generate("human-approver")
        guard = ActionGuard(
            trusted_issuers={"human-approver": approver.public_key_hex},
            rules="builtin:proof-carrying-refund",
            expected_aud="https://billing.prod",
            max_ttl_secs=300,
        )

        @guard.require_proof(
            tool="billing.refund",
            entity=lambda order_id, amount_cents: order_id,
            action_hash=lambda order_id, amount_cents: compute_action_hash(
                {"amount_cents": amount_cents, "order_id": order_id}
            ),
            now_epoch=lambda: NOW,
        )
        def refund(order_id: str, amount_cents: int) -> str:
            return f"ok:{order_id}:{amount_cents}"

        h5 = compute_action_hash({"amount_cents": 500, "order_id": "ORD-99"})
        att_5 = approver.attest(
            predicate="human_approved",
            entity_key="ORD-99",
            action_hash=h5,
            aud="https://billing.prod",
            exp=NOW + 300,
            nonce="n-5usd",
        )

        # $5 -> $50,000 parameter swap rejected.
        with pytest.raises(ProofRejectedError) as exc_swap:
            refund("ORD-99", 5_000_000, proof=ProofBundle([att_5]))
        assert exc_swap.value.verdict.rejected_attestations[0].reason == "action_hash_mismatch"

        # Wildcard action_hash="" rejected by match_action_hash=True.
        att_wild = approver.attest(
            predicate="human_approved",
            entity_key="ORD-99",
            action_hash="",
            aud="https://billing.prod",
            exp=NOW + 120,
            nonce="n-wild",
        )
        with pytest.raises(ProofRejectedError):
            refund("ORD-99", 500, proof=ProofBundle([att_wild]))

        # Staging aud rejected against prod guard.
        att_staging = approver.attest(
            predicate="human_approved",
            entity_key="ORD-99",
            action_hash=h5,
            aud="https://billing.staging",
            exp=NOW + 120,
            nonce="n-staging",
        )
        with pytest.raises(ProofRejectedError) as exc_aud:
            refund("ORD-99", 500, proof=ProofBundle([att_staging]))
        assert exc_aud.value.verdict.rejected_attestations[0].reason == "audience_mismatch"

        # Unscoped v0.1 proof rejected against scoped prod guard.
        att_unscoped = approver.attest(
            predicate="human_approved",
            entity_key="ORD-99",
            action_hash=h5,
            aud="",
            exp=NOW + 120,
            nonce="n-unscoped",
        )
        with pytest.raises(ProofRejectedError) as exc_unscoped:
            refund("ORD-99", 500, proof=ProofBundle([att_unscoped]))
        assert exc_unscoped.value.verdict.rejected_attestations[0].reason == "audience_mismatch"

        # Over-long TTL rejected.
        att_ttl = approver.attest(
            predicate="human_approved",
            entity_key="ORD-99",
            action_hash=h5,
            aud="https://billing.prod",
            exp=NOW + 301,
            nonce="n-ttl",
        )
        with pytest.raises(ProofRejectedError) as exc_ttl:
            refund("ORD-99", 500, proof=ProofBundle([att_ttl]))
        assert exc_ttl.value.verdict.rejected_attestations[0].reason == "ttl_exceeded"

        # Exact bound proof at max_ttl_secs boundary succeeds.
        assert refund("ORD-99", 500, proof=ProofBundle([att_5])) == "ok:ORD-99:500"

        # Replay of exact proof rejected.
        with pytest.raises(ProofRejectedError) as exc_replay:
            refund("ORD-99", 500, proof=ProofBundle([att_5]))
        assert exc_replay.value.verdict.rejected_attestations[0].reason == "replay_nonce"

    def test_toml_dsl_compiles_match_action_hash(self) -> None:
        toml_spec = """
[[rules]]
id = "wire_transfer_bound"
description = "wire.send requires bound approval"
when_tool = "wire.send"
match_action_hash = true

[rules.require.once]
kind = "attestation"
tool = "human_approved"
status = "ok"
require_verified_sig = true
"""
        compiled = compile_rules_toml(toml_spec)
        assert len(compiled) == 1
        assert compiled[0]["match_action_hash"] is True


class TestCliV02Upgrades:
    def test_attest_cmd_supports_action_json_and_aud(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        keys_dir = tmp_path / "keys"
        assert cli_main(["keygen", "--issuer", "ci-runner", "--out-dir", str(keys_dir)]) == 0
        capsys.readouterr()

        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        (repo_dir / "app.py").write_text("print('ok')\n", encoding="utf-8")

        action_json = '{"amount_cents":500,"order_id":"ORD-99"}'
        rc = cli_main(
            [
                "attest-cmd",
                "--key",
                str(keys_dir / "ci-runner.key"),
                "--issuer",
                "ci-runner",
                "--predicate",
                "tests_passed",
                "--entity",
                "ORD-99",
                "--repo",
                str(repo_dir),
                "--action-json",
                action_json,
                "--aud",
                "https://billing.prod",
                "--",
                sys.executable,
                "-c",
                "print('pass')",
            ]
        )
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        payload = out["attestation"]["payload"]
        assert payload["action_hash"] == compute_action_hash(
            {"amount_cents": 500, "order_id": "ORD-99"}
        )
        assert payload["aud"] == "https://billing.prod"

    def test_approve_prints_localhost_url_and_binds_action_json_and_aud(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Pick an ephemeral free port by starting a quick socket probe.
        import socket

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

        result_holder: list[int] = []

        def run_cli() -> None:
            rc = cli_main(
                [
                    "approve",
                    "--issuer",
                    "human-approver",
                    "--predicate",
                    "human_approved",
                    "--entity",
                    "ORD-99",
                    "--action-json",
                    '{"amount_cents":500,"order_id":"ORD-99"}',
                    "--aud",
                    "https://billing.prod",
                    "--port",
                    str(port),
                    "--timeout",
                    "10",
                ]
            )
            result_holder.append(rc)

        t = threading.Thread(target=run_cli, daemon=True)
        t.start()

        # Poll /api/challenge until server is listening.
        challenge_data: dict[str, Any] | None = None
        for _ in range(50):
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/challenge", timeout=1
                ) as r:
                    challenge_data = json.loads(r.read().decode("utf-8"))
                    break
            except OSError:
                time.sleep(0.05)

        assert challenge_data is not None
        assert challenge_data["payload"]["aud"] == "https://billing.prod"
        assert challenge_data["payload"]["action_hash"] == compute_action_hash(
            {"amount_cents": 500, "order_id": "ORD-99"}
        )

        # Submit valid WebAuthn assertion payload to /api/approve.
        auth_data_hex = (hashlib.sha256(b"localhost").digest() + b"\x05\x00\x00\x00\x01").hex()
        client_data_json = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": challenge_data["challenge"],
                "origin": f"http://localhost:{port}",
                "crossOrigin": False,
            }
        )
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/approve",
            data=json.dumps(
                {
                    "authenticatorDataHex": auth_data_hex,
                    "clientDataJSON": client_data_json,
                    "signatureHex": "aa" * 64,
                    "kid": "touchid-1",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2) as resp:
            assert resp.status == 200

        t.join(timeout=5)
        assert result_holder == [0]
        captured = capsys.readouterr()
        assert f"http://localhost:{port}/" in captured.err
        assert "127.0.0.1" not in captured.err
        summary = json.loads(captured.out)
        assert summary["url"] == f"http://localhost:{port}/"
        assert summary["attestation"]["payload"]["aud"] == "https://billing.prod"

    def test_enroll_passkey_cli_outputs_trusted_issuers_and_policy(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import socket

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

        result_holder: list[int] = []

        def run_cli() -> None:
            rc = cli_main(
                [
                    "enroll-passkey",
                    "--issuer",
                    "human-approver",
                    "--kid",
                    "touchid-2026",
                    "--port",
                    str(port),
                    "--timeout",
                    "10",
                ]
            )
            result_holder.append(rc)

        t = threading.Thread(target=run_cli, daemon=True)
        t.start()

        for _ in range(50):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/challenge", timeout=1):
                    break
            except OSError:
                time.sleep(0.05)

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/register",
            data=json.dumps(
                {
                    "credentialId": "cred-touchid-1",
                    "publicKeySpkiB64Url": _sample_p256_spki_b64url(),
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2) as resp:
            assert resp.status == 200

        t.join(timeout=5)
        assert result_holder == [0]
        captured = capsys.readouterr()
        assert f"http://localhost:{port}/" in captured.err
        summary = json.loads(captured.out)
        assert summary["enrolled"] is True
        assert summary["credential_id"] == "cred-touchid-1"
        assert "human-approver#touchid-2026" in summary["trusted_issuers"]
        assert summary["webauthn_policy"]["expected_origins"] == [f"http://localhost:{port}"]


def test_refund_approval_demo_runs_cleanly() -> None:
    import importlib.util

    demo_path = Path(__file__).resolve().parent.parent / "examples" / "refund_approval_demo.py"
    spec = importlib.util.spec_from_file_location("refund_approval_demo", demo_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.main()

"""Issue #45: shadow / audit-only rollout mode, KMS/HSM receipt signer, SIEM receipt
sinks, and the ``qadar verify-receipt`` compliance CLI.

Every test runs offline: webhooks use the injectable ``transport`` seam (or a
patched ``urlopen``), S3 uses mock clients, and files live under ``tmp_path``.
"""

from __future__ import annotations

import asyncio
import dataclasses
import email.message
import io
import json
import logging
import os
import stat
import threading
import urllib.request
import urllib.response
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

import qadar
from qadar import (
    ActionGuard,
    AttestationIssuer,
    CompositeReceiptSink,
    InMemoryNonceStore,
    NdjsonFileReceiptSink,
    ProofBundle,
    ProofRejectedError,
    ReceiptSigner,
    ReceiptSink,
    S3ReceiptSink,
    Verdict,
    WebhookReceiptSink,
    verify_receipt,
)
from qadar import _native as qadar_core
from qadar import sinks as sinks_module
from qadar.cli import main as cli_main
from qadar.pca import canonical_receipt_payload_bytes

NOW_EPOCH = 1_765_000_000  # 2025-12-06T05:46:40Z
EXP_EPOCH = NOW_EPOCH + 3600
STATE_HASH = "sha:bbb222"
RECEIVER_ID = "deploy-receiver"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class RecordingSink:
    """In-memory ReceiptSink that records every emitted receipt."""

    def __init__(self) -> None:
        self.receipts: list[dict[str, Any]] = []

    def emit(self, receipt: Mapping[str, Any]) -> None:
        self.receipts.append(json.loads(json.dumps(dict(receipt))))


class FailingSink:
    def __init__(self, message: str = "sink down") -> None:
        self.message = message
        self.calls = 0

    def emit(self, receipt: Mapping[str, Any]) -> None:
        del receipt
        self.calls += 1
        raise OSError(self.message)


class Ed25519TestSigner:
    """ReceiptSigner backed by a local Ed25519 key (stands in for a KMS/HSM)."""

    def __init__(self) -> None:
        self.signing_key_hex, self.public_key_hex = qadar_core.keygen()
        self.calls: list[bytes] = []

    def sign_receipt_bytes(self, canonical_payload_bytes: bytes) -> str:
        self.calls.append(canonical_payload_bytes)
        signed = json.loads(
            qadar_core.sign_receipt_json(
                self.signing_key_hex,
                canonical_payload_bytes.decode("utf-8"),
            )
        )
        return str(signed["signature_hex"])


class Issuers:
    def __init__(self) -> None:
        self.ci = AttestationIssuer.generate("ci-runner")
        self.human = AttestationIssuer.generate("human-approver")
        self.rogue = AttestationIssuer.generate("rogue-llm")

    @property
    def trusted(self) -> dict[str, str]:
        return {
            "ci-runner": self.ci.public_key_hex,
            "human-approver": self.human.public_key_hex,
        }

    def bundle(self, prefix: str, *, state_hash: str = STATE_HASH) -> ProofBundle:
        return ProofBundle(
            [
                self.ci.attest(
                    predicate="tests_passed",
                    entity_key="payments",
                    state_hash=state_hash,
                    run_id="r-audit",
                    seq=1,
                    exp=EXP_EPOCH,
                    nonce=f"{prefix}-ci",
                ),
                self.human.attest(
                    predicate="human_approved",
                    entity_key="payments",
                    state_hash=state_hash,
                    run_id="r-audit",
                    seq=2,
                    exp=EXP_EPOCH,
                    nonce=f"{prefix}-human",
                ),
            ]
        )

    def ci_only(self, prefix: str) -> ProofBundle:
        bundle = self.bundle(prefix)
        return ProofBundle(bundle.attestations[:1])

    def forged(self, prefix: str) -> ProofBundle:
        bundle = self.bundle(prefix)
        bundle.attestations[1] = self.rogue.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash=STATE_HASH,
            seq=2,
            exp=EXP_EPOCH,
            nonce=f"{prefix}-rogue",
        )
        return bundle

    def tampered(self, prefix: str) -> ProofBundle:
        bundle = self.bundle(prefix)
        bundle.attestations[1]["signature_hex"] = "00" * 64
        return bundle


@pytest.fixture
def issuers() -> Issuers:
    return Issuers()


@pytest.fixture
def receiver_keys() -> tuple[str, str]:
    signing_key_hex, public_key_hex = qadar_core.keygen()
    return signing_key_hex, public_key_hex


def _make_guard(issuers: Issuers, **kwargs: Any) -> ActionGuard:
    kwargs.setdefault("receiver_id", RECEIVER_ID)
    return ActionGuard(
        trusted_issuers=issuers.trusted,
        rules="builtin:proof-carrying-deploy",
        **kwargs,
    )


def _verify(guard: ActionGuard, proof: ProofBundle | None, *, tool: str = "deploy.prod") -> Verdict:
    return guard.verify(
        tool=tool,
        entity_key="payments",
        state_hash=STATE_HASH,
        proof=proof,
        now_epoch=NOW_EPOCH,
    )


def _wrap_deploy(guard: ActionGuard, executions: list[str]) -> Any:
    @guard.require_proof(
        tool="deploy.prod",
        entity=lambda service: service,
        state_hash=STATE_HASH,
        now_epoch=lambda: NOW_EPOCH,
    )
    def deploy(service: str, proof: Any = None) -> str:
        del proof
        executions.append(service)
        return f"deployed:{service}"

    return deploy


def _wrap_async_deploy(guard: ActionGuard, executions: list[str]) -> Any:
    @guard.require_proof(
        tool="deploy.prod",
        entity=lambda service: service,
        state_hash=STATE_HASH,
        now_epoch=lambda: NOW_EPOCH,
    )
    async def deploy(service: str, proof: Any = None) -> str:
        del proof
        await asyncio.sleep(0)
        executions.append(service)
        return f"async-deployed:{service}"

    return deploy


def _rule_ids(verdict: Verdict) -> set[str]:
    return {v.rule_id for v in verdict.violations}


def _write_json(path: Path, obj: Any) -> Path:
    path.write_text(json.dumps(obj), encoding="utf-8")
    return path


def _signed_receipts(issuers: Issuers, receiver_keys: tuple[str, str]) -> list[dict[str, Any]]:
    """Return one allowed and one denied receipt minted by an audit-mode guard."""
    sink = RecordingSink()
    guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        receipt_sink=sink,
    )
    assert _verify(guard, issuers.bundle("cli-ok")).allowed is True
    assert _verify(guard, issuers.ci_only("cli-deny")).allowed is False
    assert len(sink.receipts) == 2
    return sink.receipts


# ===========================================================================
# 1. Mode validation and Verdict fields
# ===========================================================================


@pytest.mark.parametrize("bad_mode", ["", "Audit", "ENFORCE", "shadow", "log", None, 1, True])
def test_invalid_mode_fails_closed_with_value_error(issuers: Issuers, bad_mode: Any) -> None:
    with pytest.raises(ValueError, match="mode"):
        _make_guard(issuers, mode=bad_mode)


def test_default_mode_is_enforce_and_mode_is_read_only(issuers: Issuers) -> None:
    guard = _make_guard(issuers)
    assert guard.mode == "enforce"
    assert _make_guard(issuers, mode="audit").mode == "audit"
    with pytest.raises(AttributeError):
        guard.mode = "audit"  # type: ignore[misc]


def test_verdict_mode_default_and_would_block_property() -> None:
    denied = Verdict(allowed=False)
    allowed = Verdict(allowed=True, mode="audit")
    assert denied.mode == "enforce"
    assert denied.would_block is True
    assert allowed.would_block is False
    assert allowed.mode == "audit"
    assert [f.name for f in dataclasses.fields(Verdict)][-1] == "mode"
    with pytest.raises(dataclasses.FrozenInstanceError):
        denied.allowed = True  # type: ignore[misc]


def test_constructor_rejects_bad_callback_sink_and_signer_types(issuers: Issuers) -> None:
    with pytest.raises(TypeError, match="on_audit_violation"):
        _make_guard(issuers, on_audit_violation="not-callable")
    with pytest.raises(TypeError, match="receipt_sink"):
        _make_guard(issuers, receipt_sink=object())
    with pytest.raises(TypeError, match="receipt_signer"):
        _make_guard(issuers, receipt_signer=object())


# ===========================================================================
# 2. verify(): enforce vs audit, truthful receipts, nonce accounting
# ===========================================================================


def test_enforce_verify_denial_is_truthful_and_never_calls_audit_callback(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    seen: list[Verdict] = []
    sink = RecordingSink()
    guard = _make_guard(
        issuers,
        receiver_signing_key=receiver_keys[0],
        on_audit_violation=seen.append,
        receipt_sink=sink,
    )
    verdict = _verify(guard, issuers.ci_only("enf-deny"))
    assert verdict.allowed is False
    assert verdict.mode == "enforce"
    assert verdict.would_block is True
    assert seen == []
    assert verdict.receipt is not None
    assert verdict.receipt["payload"]["allowed"] is False
    # Enforce mode also emits every minted receipt to the sink.
    assert sink.receipts == [verdict.receipt]


def test_audit_verify_denial_mints_truthful_receipt_emits_and_calls_back(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    seen: list[Verdict] = []
    sink = RecordingSink()
    guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        on_audit_violation=seen.append,
        receipt_sink=sink,
    )
    verdict = _verify(guard, issuers.ci_only("aud-deny"))

    assert verdict.allowed is False
    assert verdict.mode == "audit"
    assert verdict.would_block is True
    assert "proof_carrying_deploy" in _rule_ids(verdict)
    assert seen == [verdict]
    assert verdict.receipt is not None
    assert verdict.receipt["payload"]["allowed"] is False
    assert verify_receipt(verdict.receipt, receiver_keys[1]) == (True, None)
    # INV-9: stored once and emitted once.
    nonce = verdict.receipt["payload"]["receipt_nonce"]
    assert guard.nonce_store.get_receipt(nonce) == verdict.receipt
    assert guard.nonce_store.list_receipts() == [verdict.receipt]
    assert sink.receipts == [verdict.receipt]
    # INV-4: no nonce consumed on a denied call.
    assert guard.consumed_nonces == frozenset()


def test_audit_verify_allowed_consumes_nonces_and_replay_is_denied(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    seen: list[Verdict] = []
    guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        on_audit_violation=seen.append,
    )
    bundle = issuers.bundle("aud-ok")
    verdict = _verify(guard, bundle)
    assert verdict.allowed is True
    assert verdict.mode == "audit"
    assert verdict.would_block is False
    assert verdict.receipt is not None
    assert verdict.receipt["payload"]["allowed"] is True
    assert seen == []
    assert guard.consumed_nonces == frozenset(
        {("ci-runner", "aud-ok-ci"), ("human-approver", "aud-ok-human")}
    )

    replay = _verify(guard, bundle)
    assert replay.allowed is False
    assert replay.mode == "audit"
    assert {r.reason for r in replay.rejected_attestations} == {"replay_nonce"}
    assert seen == [replay]


def test_audit_denied_bundle_burns_no_sibling_nonce(issuers: Issuers) -> None:
    guard = _make_guard(issuers, mode="audit")
    forged = issuers.forged("sib")
    denied = _verify(guard, forged)
    assert denied.allowed is False
    assert guard.consumed_nonces == frozenset()

    # The genuine CI attestation from the denied bundle is still usable.
    retry = ProofBundle([forged.attestations[0], issuers.bundle("sib").attestations[1]])
    assert _verify(guard, retry).allowed is True
    assert ("ci-runner", "sib-ci") in guard.consumed_nonces


def test_record_batch_false_without_conflict_fails_closed(issuers: Issuers) -> None:
    class SilentConflictStore(InMemoryNonceStore):
        def record_batch(
            self,
            entries: Sequence[tuple[str, str, int]],
            now_epoch: int | None = None,
        ) -> tuple[bool, tuple[str, str] | None]:
            del entries, now_epoch
            return False, None

    for mode in ("enforce", "audit"):
        seen: list[Verdict] = []
        guard = _make_guard(
            issuers,
            mode=mode,
            nonce_store=SilentConflictStore(),
            on_audit_violation=seen.append,
        )
        verdict = _verify(guard, issuers.bundle(f"silent-{mode}"))
        assert verdict.allowed is False
        assert "replay_protection" in _rule_ids(verdict)
        rejected = [(r.index, r.issuer, r.reason) for r in verdict.rejected_attestations]
        assert rejected == [(0, "ci-runner", "replay_nonce")]
        assert verdict.rejected_attestations[0].nonce == f"silent-{mode}-ci"
        assert verdict.accepted_attestation_count == 1
        assert seen == ([verdict] if mode == "audit" else [])
        assert guard.consumed_nonces == frozenset()


def test_audit_callback_exception_is_contained_in_verify(
    issuers: Issuers, receiver_keys: tuple[str, str], caplog: pytest.LogCaptureFixture
) -> None:
    calls: list[Verdict] = []

    def exploding_callback(verdict: Verdict) -> None:
        calls.append(verdict)
        raise RuntimeError("pager is down")

    guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        on_audit_violation=exploding_callback,
    )
    with caplog.at_level(logging.ERROR, logger="qadar.pca"):
        verdict = _verify(guard, issuers.ci_only("boom"))
    assert verdict.allowed is False
    assert verdict.receipt is not None
    assert verdict.receipt["payload"]["allowed"] is False
    assert calls == [verdict]
    assert any("on_audit_violation" in rec.getMessage() for rec in caplog.records)


def test_receipt_sink_error_propagates_after_receipt_is_stored(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    sink = FailingSink("siem unreachable")
    guard = _make_guard(issuers, receiver_signing_key=receiver_keys[0], receipt_sink=sink)
    with pytest.raises(OSError, match="siem unreachable"):
        _verify(guard, issuers.bundle("sinkfail"))
    assert sink.calls == 1
    stored = guard.nonce_store.list_receipts()
    assert len(stored) == 1
    assert stored[0]["payload"]["allowed"] is True
    assert verify_receipt(stored[0], receiver_keys[1]) == (True, None)


# ===========================================================================
# 3. require_proof(): enforce blocks, audit records and runs
# ===========================================================================


def test_enforce_require_proof_sync_blocks_and_never_runs(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    seen: list[Verdict] = []
    guard = _make_guard(
        issuers,
        receiver_signing_key=receiver_keys[0],
        on_audit_violation=seen.append,
    )
    executions: list[str] = []
    deploy = _wrap_deploy(guard, executions)

    with pytest.raises(ProofRejectedError) as missing:
        deploy("payments")
    assert missing.value.verdict.allowed is False
    with pytest.raises(ProofRejectedError, match="Malformed proof bundle"):
        deploy("payments", proof="{not-json")
    with pytest.raises(ProofRejectedError, match="Malformed proof bundle"):
        deploy("payments", proof=[1, 2])
    with pytest.raises(ProofRejectedError, match="Malformed proof bundle"):
        deploy("payments", proof=42)
    with pytest.raises(ProofRejectedError) as bad_sig:
        deploy("payments", proof=issuers.tampered("enf-sig"))
    assert bad_sig.value.verdict.mode == "enforce"

    assert executions == []
    assert seen == []
    assert guard.consumed_nonces == frozenset()
    assert deploy("payments", proof=issuers.bundle("enf-ok")) == "deployed:payments"
    assert executions == ["payments"]


def test_enforce_require_proof_async_never_awaits_body(issuers: Issuers) -> None:
    guard = _make_guard(issuers)
    executions: list[str] = []
    deploy = _wrap_async_deploy(guard, executions)

    async def _run() -> None:
        for bad_proof in (None, "{bad", [3], 7, issuers.forged("enf-async")):
            with pytest.raises(ProofRejectedError):
                await deploy("payments", proof=bad_proof)
        assert executions == []
        result = await deploy("payments", proof=issuers.bundle("enf-async-ok"))
        assert result == "async-deployed:payments"

    asyncio.run(_run())
    assert executions == ["payments"]


def test_audit_require_proof_sync_missing_proof_runs_with_denied_receipt(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    seen: list[Verdict] = []
    sink = RecordingSink()
    guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        on_audit_violation=seen.append,
        receipt_sink=sink,
    )
    executions: list[str] = []
    deploy = _wrap_deploy(guard, executions)

    assert deploy("payments") == "deployed:payments"
    assert executions == ["payments"]
    assert len(seen) == 1
    verdict = seen[0]
    assert verdict.allowed is False
    assert verdict.mode == "audit"
    assert "missing_proof" in _rule_ids(verdict)
    assert verdict.receipt is not None
    assert sink.receipts == [verdict.receipt]
    assert guard.nonce_store.list_receipts() == [verdict.receipt]
    assert verdict.receipt["payload"]["allowed"] is False
    assert verify_receipt(verdict.receipt, receiver_keys[1]) == (True, None)


@pytest.mark.parametrize("bad_proof", ["{not-json", "!!!corrupt!!!", [1, "x"], 42, b"raw"])
def test_audit_require_proof_sync_malformed_proof_runs_with_one_denied_receipt(
    issuers: Issuers, receiver_keys: tuple[str, str], bad_proof: Any
) -> None:
    seen: list[Verdict] = []
    sink = RecordingSink()
    guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        on_audit_violation=seen.append,
        receipt_sink=sink,
    )
    executions: list[str] = []
    deploy = _wrap_deploy(guard, executions)

    assert deploy("payments", proof=bad_proof) == "deployed:payments"
    assert executions == ["payments"]
    assert len(seen) == 1
    assert seen[0].allowed is False
    assert "malformed_proof" in _rule_ids(seen[0])
    assert any("Malformed proof bundle" in v.message for v in seen[0].violations)
    assert len(sink.receipts) == 1
    assert sink.receipts[0]["payload"]["allowed"] is False
    assert guard.consumed_nonces == frozenset()


def test_audit_require_proof_sync_invalid_signature_runs_without_burning_nonces(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    seen: list[Verdict] = []
    sink = RecordingSink()
    guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        on_audit_violation=seen.append,
        receipt_sink=sink,
    )
    executions: list[str] = []
    deploy = _wrap_deploy(guard, executions)

    assert deploy("payments", proof=issuers.tampered("aud-sig")) == "deployed:payments"
    assert executions == ["payments"]
    assert len(seen) == 1
    assert seen[0].allowed is False
    assert seen[0].would_block is True
    assert [r.issuer for r in seen[0].rejected_attestations] == ["human-approver"]
    assert len(sink.receipts) == 1
    assert sink.receipts[0]["payload"]["allowed"] is False
    assert guard.consumed_nonces == frozenset()


def test_audit_require_proof_sync_valid_proof_consumes_nonces(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    seen: list[Verdict] = []
    sink = RecordingSink()
    guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        on_audit_violation=seen.append,
        receipt_sink=sink,
    )
    executions: list[str] = []
    deploy = _wrap_deploy(guard, executions)
    bundle = issuers.bundle("aud-valid")

    assert deploy("payments", proof=bundle.to_header()) == "deployed:payments"
    assert seen == []
    assert [r["payload"]["allowed"] for r in sink.receipts] == [True]
    assert len(guard.consumed_nonces) == 2

    # Replay in audit mode: still runs, but is recorded as a truthful denial.
    assert deploy("payments", proof=bundle) == "deployed:payments"
    assert executions == ["payments", "payments"]
    assert len(seen) == 1
    assert [r["payload"]["allowed"] for r in sink.receipts] == [True, False]


def test_audit_require_proof_async_runs_for_missing_malformed_invalid_and_valid(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    seen: list[Verdict] = []
    sink = RecordingSink()
    guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        on_audit_violation=seen.append,
        receipt_sink=sink,
    )
    executions: list[str] = []
    deploy = _wrap_async_deploy(guard, executions)

    async def _run() -> list[str]:
        return [
            await deploy("payments"),
            await deploy("payments", proof="{broken"),
            await deploy("payments", proof=issuers.tampered("aud-async")),
            await deploy("payments", proof=issuers.bundle("aud-async-ok").to_json()),
        ]

    results = asyncio.run(_run())
    assert results == ["async-deployed:payments"] * 4
    assert len(executions) == 4
    assert [r["payload"]["allowed"] for r in sink.receipts] == [False, False, False, True]
    assert len(seen) == 3
    assert all(v.allowed is False and v.mode == "audit" for v in seen)
    assert "missing_proof" in _rule_ids(seen[0])
    assert "malformed_proof" in _rule_ids(seen[1])
    assert guard.consumed_nonces == frozenset(
        {("ci-runner", "aud-async-ok-ci"), ("human-approver", "aud-async-ok-human")}
    )


def test_missing_proof_is_denied_in_audit_even_when_rules_alone_pass(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    sink = RecordingSink()
    seen: list[Verdict] = []
    audit_guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        receipt_sink=sink,
        on_audit_violation=seen.append,
    )
    # No rule triggers on status.read, so verify() alone allows it.
    assert _verify(audit_guard, None, tool="status.read").allowed is True
    sink.receipts.clear()

    @audit_guard.require_proof(tool="status.read", entity="payments", now_epoch=lambda: NOW_EPOCH)
    def read_status() -> str:
        return "ok"

    assert read_status() == "ok"
    assert len(sink.receipts) == 1
    assert sink.receipts[0]["payload"]["allowed"] is False
    assert sink.receipts[0]["payload"]["tool"] == "status.read"
    assert len(seen) == 1
    assert _rule_ids(seen[0]) == {"missing_proof"}

    enforce_guard = _make_guard(issuers)

    @enforce_guard.require_proof(tool="status.read", entity="payments", now_epoch=lambda: NOW_EPOCH)
    def read_status_enforced() -> str:
        return "ok"

    with pytest.raises(ProofRejectedError, match="Missing required proof bundle"):
        read_status_enforced()


def test_audit_callback_exception_never_blocks_wrapped_call(
    issuers: Issuers, caplog: pytest.LogCaptureFixture
) -> None:
    def exploding_callback(verdict: Verdict) -> None:
        raise ValueError(f"cannot page for {verdict.allowed}")

    guard = _make_guard(issuers, mode="audit", on_audit_violation=exploding_callback)
    executions: list[str] = []
    deploy = _wrap_deploy(guard, executions)
    with caplog.at_level(logging.ERROR, logger="qadar.pca"):
        assert deploy("payments", proof=issuers.forged("cb")) == "deployed:payments"
        assert deploy("payments") == "deployed:payments"
    assert executions == ["payments", "payments"]
    assert len([rec for rec in caplog.records if rec.name == "qadar.pca"]) == 2


def test_audit_require_proof_propagates_receipt_sink_failure(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        receipt_sink=FailingSink("audit log full"),
    )
    executions: list[str] = []
    deploy = _wrap_deploy(guard, executions)
    with pytest.raises(OSError, match="audit log full"):
        deploy("payments")
    assert executions == []
    assert len(guard.nonce_store.list_receipts()) == 1


# ===========================================================================
# 4. KMS/HSM ReceiptSigner hook
# ===========================================================================


def test_receipt_signer_protocol_object_produces_verifiable_receipts(issuers: Issuers) -> None:
    signer = Ed25519TestSigner()
    assert isinstance(signer, ReceiptSigner)
    sink = RecordingSink()
    guard = _make_guard(issuers, mode="audit", receipt_signer=signer, receipt_sink=sink)

    allowed = _verify(guard, issuers.bundle("kms-ok"))
    denied = _verify(guard, issuers.ci_only("kms-deny"))
    for verdict in (allowed, denied):
        assert verdict.receipt is not None
        assert set(verdict.receipt) == {"payload", "signature_hex"}
        assert verify_receipt(verdict.receipt, signer.public_key_hex) == (True, None)
    assert [r["payload"]["allowed"] for r in sink.receipts] == [True, False]
    # INV-7: the signer saw sorted-key compact JSON of the exact payload.
    assert len(signer.calls) == 2
    for raw, receipt in zip(signer.calls, sink.receipts, strict=True):
        expected = json.dumps(receipt["payload"], separators=(",", ":"), sort_keys=True)
        assert raw == expected.encode("utf-8")
        assert raw == canonical_receipt_payload_bytes(receipt["payload"])


def test_receipt_signer_plain_callable_and_tamper_detection(issuers: Issuers) -> None:
    backing = Ed25519TestSigner()

    def kms_sign(canonical_payload_bytes: bytes) -> str:
        return backing.sign_receipt_bytes(canonical_payload_bytes).upper()

    guard = _make_guard(issuers, receipt_signer=kms_sign)
    verdict = _verify(guard, issuers.bundle("callable"))
    assert verdict.receipt is not None
    assert verdict.receipt["signature_hex"] == verdict.receipt["signature_hex"].lower()
    assert verify_receipt(verdict.receipt, backing.public_key_hex) == (True, None)
    stored = guard.nonce_store.get_receipt(verdict.receipt["payload"]["receipt_nonce"])
    assert stored == verdict.receipt

    tampered = json.loads(json.dumps(verdict.receipt))
    tampered["payload"]["allowed"] = False
    assert verify_receipt(tampered, backing.public_key_hex)[0] is False


@pytest.mark.parametrize(
    "bad_signature",
    ["", "ab" * 63, "ab" * 65, "zz" * 64, " " + "ab" * 64, "ab" * 64 + "\n", 12345, None],
)
def test_receipt_signer_malformed_signature_fails_closed(
    issuers: Issuers, bad_signature: Any
) -> None:
    def bad_signer(canonical_payload_bytes: bytes) -> Any:
        del canonical_payload_bytes
        return bad_signature

    sink = RecordingSink()
    guard = _make_guard(issuers, receipt_signer=bad_signer, receipt_sink=sink)
    with pytest.raises(ValueError, match="128-char hex"):
        _verify(guard, issuers.bundle("badsig"))
    assert sink.receipts == []
    assert guard.nonce_store.list_receipts() == []


def test_receipt_signer_and_signing_key_are_mutually_exclusive(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    with pytest.raises(ValueError, match="receipt_signer"):
        _make_guard(
            issuers,
            receiver_signing_key=receiver_keys[0],
            receipt_signer=Ed25519TestSigner(),
        )


# ===========================================================================
# 5. Receipt sinks
# ===========================================================================


def test_sinks_satisfy_protocol_and_are_package_exports(tmp_path: Path) -> None:
    for name in (
        "ReceiptSink",
        "ReceiptSigner",
        "NdjsonFileReceiptSink",
        "WebhookReceiptSink",
        "S3ReceiptSink",
        "CompositeReceiptSink",
    ):
        assert name in qadar.__all__
        assert getattr(qadar, name) is getattr(sinks_module, name)
    instances = [
        NdjsonFileReceiptSink(tmp_path / "r.ndjson"),
        WebhookReceiptSink("https://siem.example/ingest", transport=lambda *_: 204),
        S3ReceiptSink("bucket", put_object=lambda **_: None),
        CompositeReceiptSink([]),
        RecordingSink(),
    ]
    for sink in instances:
        assert isinstance(sink, ReceiptSink)
    assert not isinstance(object(), ReceiptSink)


def test_ndjson_sink_concurrent_threads_permissions_and_canonical_lines(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "dir" / "receipts.ndjson"
    sink = NdjsonFileReceiptSink(path, fsync=True)
    workers, per_worker = 8, 25

    def worker(worker_id: int) -> None:
        for seq in range(per_worker):
            sink.emit({"signature_hex": "ab", "payload": {"w": worker_id, "seq": seq, "s": "é"}})

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    raw = path.read_bytes()
    assert raw.endswith(b"\n")
    lines = raw.decode("utf-8").split("\n")[:-1]
    assert len(lines) == workers * per_worker
    seen = set()
    for line in lines:
        parsed = json.loads(line)
        assert line == json.dumps(parsed, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
        seen.add((parsed["payload"]["w"], parsed["payload"]["seq"]))
    assert len(seen) == workers * per_worker
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_ndjson_sink_appends_to_existing_file_without_changing_its_mode(tmp_path: Path) -> None:
    path = tmp_path / "existing.ndjson"
    path.write_text('{"payload":{},"signature_hex":"00"}\n', encoding="utf-8")
    if os.name != "nt":
        path.chmod(0o640)
    NdjsonFileReceiptSink(str(path)).emit({"payload": {"b": 1}, "signature_hex": "ff"})
    assert path.read_text(encoding="utf-8").splitlines() == [
        '{"payload":{},"signature_hex":"00"}',
        '{"payload":{"b":1},"signature_hex":"ff"}',
    ]
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o640
    with pytest.raises(ValueError):
        NdjsonFileReceiptSink("")
    with pytest.raises(TypeError):
        NdjsonFileReceiptSink(tmp_path / "x.ndjson").emit(["not", "a", "mapping"])


def test_ndjson_unicode_line_separators_round_trip_through_cli(
    issuers: Issuers, receiver_keys: tuple[str, str], tmp_path: Path
) -> None:
    separators = ["\u2028", "\u2029", "\u0085"]
    key_log = tmp_path / "key.ndjson"
    signer_log = tmp_path / "signer.ndjson"
    signer = Ed25519TestSigner()
    key_guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        receipt_sink=NdjsonFileReceiptSink(key_log),
    )
    signer_guard = _make_guard(
        issuers,
        mode="audit",
        receipt_signer=signer,
        receipt_sink=NdjsonFileReceiptSink(signer_log),
    )
    for guard in (key_guard, signer_guard):
        for sep in separators:
            verdict = guard.verify(
                tool="deploy.prod",
                entity_key=f"pay{sep}ments",
                state_hash=f"sha{sep}x",
                proof=None,
                now_epoch=NOW_EPOCH,
            )
            assert verdict.allowed is False

    for log_path, pubkey in ((key_log, receiver_keys[1]), (signer_log, signer.public_key_hex)):
        text = log_path.read_text(encoding="utf-8")
        # Records are LF-terminated; the separators stay raw inside JSON strings.
        assert text.count("\n") == len(separators)
        assert len(text.splitlines()) > len(separators)
        entities = [json.loads(line)["payload"]["entity_key"] for line in text.split("\n")[:-1]]
        assert entities == [f"pay{sep}ments" for sep in separators]
        args = ["verify-receipt", str(log_path), "--ndjson", "--pubkey", pubkey]
        assert cli_main(args) == 0
        assert cli_main([*args, "--expect-allowed", "false"]) == 0


def test_cli_verify_receipt_ndjson_accepts_crlf_line_endings(
    issuers: Issuers, receiver_keys: tuple[str, str], tmp_path: Path
) -> None:
    receipts = _signed_receipts(issuers, receiver_keys)
    path = tmp_path / "crlf.ndjson"
    path.write_bytes(("\r\n".join(json.dumps(r) for r in receipts) + "\r\n").encode("utf-8"))
    assert cli_main(["verify-receipt", str(path), "--ndjson", "--pubkey", receiver_keys[1]]) == 0


def test_ndjson_sink_round_trips_into_verify_receipt_cli(
    issuers: Issuers, receiver_keys: tuple[str, str], tmp_path: Path
) -> None:
    log_path = tmp_path / "audit" / "receipts.ndjson"
    guard = _make_guard(
        issuers,
        mode="audit",
        receiver_signing_key=receiver_keys[0],
        receipt_sink=NdjsonFileReceiptSink(log_path),
    )
    executions: list[str] = []
    deploy = _wrap_deploy(guard, executions)
    deploy("payments", proof=issuers.bundle("nd-ok"))
    deploy("payments")
    deploy("payments", proof="{malformed")
    assert len(executions) == 3

    base = ["verify-receipt", str(log_path), "--pubkey", receiver_keys[1], "--ndjson"]
    assert cli_main(base) == 0
    assert cli_main([*base, "--expect-receiver", RECEIVER_ID, "--expect-tool", "deploy.prod"]) == 0
    assert cli_main([*base, "--expect-allowed", "true"]) == 1

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["payload"]["allowed"] for line in lines] == [True, False, False]


@pytest.mark.parametrize(
    "bad_url",
    ["", "   ", "file:///etc/passwd", "ftp://siem.example/x", "http://", "https:///path", "siem"],
)
def test_webhook_sink_rejects_non_http_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        WebhookReceiptSink(bad_url, transport=lambda *_: 200)


@pytest.mark.parametrize("bad_timeout", [0, -1, 0.0, float("nan"), float("inf"), True])
def test_webhook_sink_rejects_non_positive_timeout(bad_timeout: Any) -> None:
    with pytest.raises(ValueError, match="timeout"):
        WebhookReceiptSink("https://siem.example/ingest", timeout=bad_timeout)


def test_webhook_sink_posts_canonical_json_via_transport() -> None:
    calls: list[tuple[str, bytes, dict[str, str], float]] = []

    def transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> int:
        calls.append((url, body, headers, timeout))
        return 202

    sink = WebhookReceiptSink(
        "https://siem.example/ingest?src=qadar",
        headers={"Authorization": "Bearer t0k3n", "content-type": "text/plain"},
        timeout=2.5,
        transport=transport,
    )
    receipt = {"signature_hex": "cd" * 64, "payload": {"tool": "deploy.prod", "allowed": False}}
    sink.emit(receipt)
    assert len(calls) == 1
    url, body, headers, timeout = calls[0]
    assert url == "https://siem.example/ingest?src=qadar"
    assert json.loads(body) == receipt
    assert body == json.dumps(receipt, separators=(",", ":"), sort_keys=True).encode("utf-8")
    assert headers == {"Authorization": "Bearer t0k3n", "Content-Type": "application/json"}
    assert timeout == 2.5


@pytest.mark.parametrize("status", [199, 301, 400, 404, 500, 503])
def test_webhook_sink_raises_on_non_2xx_status(status: int) -> None:
    sink = WebhookReceiptSink("http://siem.local/ingest", transport=lambda *_: status)
    with pytest.raises(RuntimeError, match=str(status)):
        sink.emit({"payload": {}, "signature_hex": ""})


class CannedHttpsHandler(urllib.request.HTTPSHandler):
    """Offline network stand-in: answers every HTTPS request with one canned status."""

    def __init__(self, status: int, location: str = "") -> None:
        super().__init__()
        self.status = status
        self.location = location
        self.requests: list[urllib.request.Request] = []

    def https_open(self, req: urllib.request.Request) -> urllib.response.addinfourl:
        self.requests.append(req)
        headers = email.message.Message()
        if self.location:
            headers["Location"] = self.location
        body = io.BytesIO(b"")
        response = urllib.response.addinfourl(body, headers, req.full_url, self.status)
        response.msg = "canned"
        return response


def _install_canned_https(
    monkeypatch: pytest.MonkeyPatch, handler: CannedHttpsHandler
) -> list[Any]:
    """Route the default webhook opener through ``handler`` instead of the network."""
    real_build_opener = urllib.request.build_opener
    built_with: list[Any] = []

    def build_opener(*handlers: Any) -> urllib.request.OpenerDirector:
        built_with.extend(handlers)
        return real_build_opener(*handlers, handler)

    monkeypatch.setattr(sinks_module.urllib.request, "build_opener", build_opener)
    return built_with


@pytest.mark.parametrize("status", [200, 202, 204])
def test_webhook_sink_default_transport_posts_via_stdlib_opener(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    handler = CannedHttpsHandler(status)
    built_with = _install_canned_https(monkeypatch, handler)
    sink = WebhookReceiptSink("https://siem.example/hook", headers={"X-Tenant": "acme"})
    sink.emit({"payload": {"a": 1}, "signature_hex": "00"})

    assert any(type(h).__name__ == "_NoRedirectHandler" for h in built_with)
    assert len(handler.requests) == 1
    request = handler.requests[0]
    assert request.get_method() == "POST"
    assert request.full_url == "https://siem.example/hook"
    assert request.data == b'{"payload":{"a":1},"signature_hex":"00"}'
    assert request.get_header("Content-type") == "application/json"
    assert request.get_header("X-tenant") == "acme"
    assert request.timeout == 5.0


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize(
    "location",
    ["https://evil.example/collect", "http://siem.example/hook", "ftp://siem.example/hook"],
)
def test_webhook_sink_default_transport_never_follows_redirects(
    monkeypatch: pytest.MonkeyPatch, status: int, location: str
) -> None:
    handler = CannedHttpsHandler(status, location=location)
    _install_canned_https(monkeypatch, handler)
    sink = WebhookReceiptSink(
        "https://siem.example/hook",
        headers={"Authorization": "Bearer s3cret"},
    )
    with pytest.raises(RuntimeError, match=str(status)):
        sink.emit({"payload": {"tool": "deploy.prod"}, "signature_hex": "00"})
    # Exactly one request, to the configured URL: Location was never followed,
    # so neither the body nor the Authorization header went anywhere else.
    assert [r.full_url for r in handler.requests] == ["https://siem.example/hook"]
    assert handler.requests[0].get_method() == "POST"


@pytest.mark.parametrize("status", [400, 404, 500, 502])
def test_webhook_sink_default_transport_raises_on_error_status(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    handler = CannedHttpsHandler(status)
    _install_canned_https(monkeypatch, handler)
    sink = WebhookReceiptSink("https://siem.example/hook")
    with pytest.raises(RuntimeError, match=str(status)):
        sink.emit({"payload": {}, "signature_hex": "00"})
    assert len(handler.requests) == 1


def test_s3_sink_utc_date_key_layout_with_client_and_put_object(
    issuers: Issuers, receiver_keys: tuple[str, str]
) -> None:
    class MockS3Client:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def put_object(self, **kwargs: Any) -> dict[str, Any]:
            self.calls.append(kwargs)
            return {"ETag": "etag"}

    client = MockS3Client()
    guard = _make_guard(
        issuers,
        receiver_signing_key=receiver_keys[0],
        receipt_sink=S3ReceiptSink("audit-bucket", "/qadar/receipts/", client=client),
    )
    verdict = _verify(guard, issuers.bundle("s3"))
    assert verdict.receipt is not None
    nonce = verdict.receipt["payload"]["receipt_nonce"]
    assert len(client.calls) == 1
    call = client.calls[0]
    assert call["Bucket"] == "audit-bucket"
    assert call["Key"] == f"qadar/receipts/2025/12/06/{nonce}.json"
    assert call["ContentType"] == "application/json"
    assert json.loads(call["Body"]) == verdict.receipt

    puts: list[dict[str, Any]] = []
    bare = S3ReceiptSink("b", put_object=lambda **kw: puts.append(kw))
    end_of_year = {"payload": {"executed_at": 1_767_225_599, "receipt_nonce": "n1"}}
    new_year = {"payload": {"executed_at": 1_767_225_600, "receipt_nonce": "n2"}}
    bare.emit(end_of_year)
    bare.emit(new_year)
    assert [p["Key"] for p in puts] == ["2025/12/31/n1.json", "2026/01/01/n2.json"]
    assert bare.key_for(new_year) == "2026/01/01/n2.json"


def test_s3_sink_validation_fails_closed() -> None:
    def noop(**kwargs: Any) -> None:
        del kwargs

    with pytest.raises(ValueError, match="bucket"):
        S3ReceiptSink("", put_object=noop)
    for traversal in ("../escape", "logs/../../etc", "a/.."):
        with pytest.raises(ValueError, match=r"\.\."):
            S3ReceiptSink("bucket", traversal, put_object=noop)
    with pytest.raises(ValueError, match="exactly one"):
        S3ReceiptSink("bucket")
    with pytest.raises(ValueError, match="exactly one"):
        S3ReceiptSink("bucket", client=object(), put_object=noop)
    with pytest.raises(TypeError, match="put_object"):
        S3ReceiptSink("bucket", client=object())

    sink = S3ReceiptSink("bucket", put_object=noop)
    for bad_receipt in (
        {},
        {"payload": "x"},
        {"payload": {"receipt_nonce": "n"}},
        {"payload": {"executed_at": True, "receipt_nonce": "n"}},
        {"payload": {"executed_at": -5, "receipt_nonce": "n"}},
        {"payload": {"executed_at": 1, "receipt_nonce": ""}},
        {"payload": {"executed_at": 1, "receipt_nonce": "../../x"}},
        {"payload": {"executed_at": 1, "receipt_nonce": "a/b"}},
    ):
        with pytest.raises(ValueError):
            sink.emit(bad_receipt)


def test_composite_sink_fail_fast_false_delivers_to_all_then_raises() -> None:
    first, last = RecordingSink(), RecordingSink()
    broken_a, broken_b = FailingSink("a down"), FailingSink("b down")
    composite = CompositeReceiptSink([first, broken_a, broken_b, last])
    receipt = {"payload": {"n": 1}, "signature_hex": "00"}
    with pytest.raises(RuntimeError, match="2 of 4 receipt sinks failed") as excinfo:
        composite.emit(receipt)
    assert "a down" in str(excinfo.value)
    assert "b down" in str(excinfo.value)
    assert isinstance(excinfo.value.__cause__, OSError)
    assert first.receipts == [receipt]
    assert last.receipts == [receipt]
    assert broken_a.calls == broken_b.calls == 1

    healthy = CompositeReceiptSink([first, last])
    healthy.emit(receipt)
    assert len(first.receipts) == len(last.receipts) == 2


def test_composite_sink_fail_fast_true_reraises_first_error() -> None:
    first, last = RecordingSink(), RecordingSink()
    broken = FailingSink("primary siem down")
    composite = CompositeReceiptSink([first, broken, last], fail_fast=True)
    with pytest.raises(OSError, match="primary siem down"):
        composite.emit({"payload": {}, "signature_hex": "00"})
    assert len(first.receipts) == 1
    assert last.receipts == []
    with pytest.raises(TypeError):
        CompositeReceiptSink([object()])


# ===========================================================================
# 6. qadar verify-receipt compliance CLI
# ===========================================================================


def test_cli_verify_receipt_single_valid_receipt_exits_0(
    issuers: Issuers,
    receiver_keys: tuple[str, str],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    allowed_receipt, denied_receipt = _signed_receipts(issuers, receiver_keys)
    path = _write_json(tmp_path / "receipt.json", allowed_receipt)
    assert cli_main(["verify-receipt", str(path), "--pubkey", receiver_keys[1]]) == 0
    out = capsys.readouterr().out
    assert "PASS" in out
    assert "1 receipt(s) checked, 1 passed, 0 failed" in out

    denied_path = _write_json(tmp_path / "denied.json", denied_receipt)
    assert cli_main(["verify-receipt", str(denied_path), "--pubkey", receiver_keys[1]]) == 0


def test_cli_verify_receipt_ndjson_multi_receipt_log_exits_0(
    issuers: Issuers, receiver_keys: tuple[str, str], tmp_path: Path
) -> None:
    receipts = _signed_receipts(issuers, receiver_keys)
    path = tmp_path / "log.ndjson"
    content = "\n" + "\n\n".join(json.dumps(r) for r in receipts) + "\n   \n"
    path.write_text(content, encoding="utf-8")
    assert cli_main(["verify-receipt", str(path), "--ndjson", "--pubkey", receiver_keys[1]]) == 0


def test_cli_verify_receipt_tampered_payload_or_signature_exits_1(
    issuers: Issuers,
    receiver_keys: tuple[str, str],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    allowed_receipt, denied_receipt = _signed_receipts(issuers, receiver_keys)

    flipped = json.loads(json.dumps(denied_receipt))
    flipped["payload"]["allowed"] = True
    path = _write_json(tmp_path / "flipped.json", flipped)
    assert cli_main(["verify-receipt", str(path), "--pubkey", receiver_keys[1]]) == 1
    assert "FAIL" in capsys.readouterr().out

    bad_sig = json.loads(json.dumps(allowed_receipt))
    bad_sig["signature_hex"] = "00" * 64
    path = _write_json(tmp_path / "badsig.json", bad_sig)
    assert cli_main(["verify-receipt", str(path), "--pubkey", receiver_keys[1]]) == 1

    log_path = tmp_path / "mixed.ndjson"
    log_lines = [json.dumps(allowed_receipt), json.dumps(flipped)]
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    log_args = ["verify-receipt", str(log_path), "--ndjson", "--pubkey", receiver_keys[1]]
    assert cli_main(log_args) == 1


def test_cli_verify_receipt_wrong_pubkey_exits_1(
    issuers: Issuers, receiver_keys: tuple[str, str], tmp_path: Path
) -> None:
    allowed_receipt, _ = _signed_receipts(issuers, receiver_keys)
    path = _write_json(tmp_path / "receipt.json", allowed_receipt)
    _, other_pub = qadar_core.keygen()
    assert cli_main(["verify-receipt", str(path), "--pubkey", other_pub]) == 1


def test_cli_verify_receipt_pubkey_file_raw_hex_and_json_keyfiles(
    issuers: Issuers, receiver_keys: tuple[str, str], tmp_path: Path
) -> None:
    allowed_receipt, _ = _signed_receipts(issuers, receiver_keys)
    path = _write_json(tmp_path / "receipt.json", allowed_receipt)
    raw_file = tmp_path / "receiver.pub"
    raw_file.write_text(receiver_keys[1].upper() + "\n", encoding="utf-8")
    keygen_style = _write_json(
        tmp_path / "receiver.key",
        {"issuer_id": "r", "public_key_hex": receiver_keys[1], "signing_key_hex": "00" * 32},
    )
    alt_style = _write_json(tmp_path / "alt.json", {"pubkey_hex": receiver_keys[1]})
    for key_file in (raw_file, keygen_style, alt_style):
        assert cli_main(["verify-receipt", str(path), "--pubkey-file", str(key_file)]) == 0


def test_cli_verify_receipt_expectations_pass_and_mismatch(
    issuers: Issuers,
    receiver_keys: tuple[str, str],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    allowed_receipt, denied_receipt = _signed_receipts(issuers, receiver_keys)
    ok_path = _write_json(tmp_path / "ok.json", allowed_receipt)
    denied_path = _write_json(tmp_path / "denied.json", denied_receipt)
    base = ["verify-receipt", str(ok_path), "--pubkey", receiver_keys[1]]

    matching = [
        "--expect-receiver",
        RECEIVER_ID,
        "--expect-tool",
        "deploy.prod",
        "--expect-entity",
        "payments",
        "--expect-allowed",
        "true",
    ]
    assert cli_main([*base, *matching]) == 0
    capsys.readouterr()

    for mismatch in (
        ["--expect-receiver", "other-receiver"],
        ["--expect-tool", "billing.refund"],
        ["--expect-entity", "ledger"],
        ["--expect-allowed", "false"],
    ):
        assert cli_main([*base, *mismatch]) == 1
        assert mismatch[0] in capsys.readouterr().out

    denied_args = ["verify-receipt", str(denied_path), "--pubkey", receiver_keys[1]]
    assert cli_main([*denied_args, "--expect-allowed", "FALSE"]) == 0
    assert cli_main([*denied_args, "--expect-allowed", "true"]) == 1


def test_cli_verify_receipt_json_report_schema(
    issuers: Issuers,
    receiver_keys: tuple[str, str],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    allowed_receipt, denied_receipt = _signed_receipts(issuers, receiver_keys)
    path = tmp_path / "log.ndjson"
    log_lines = [json.dumps(allowed_receipt), json.dumps(denied_receipt)]
    path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    code = cli_main(
        [
            "verify-receipt",
            str(path),
            "--ndjson",
            "--json",
            "--pubkey",
            receiver_keys[1],
            "--expect-allowed",
            "true",
        ]
    )
    assert code == 1
    report = json.loads(capsys.readouterr().out)
    assert set(report) == {"valid", "checked", "passed", "failed", "results"}
    assert report["valid"] is False
    assert (report["checked"], report["passed"], report["failed"]) == (2, 1, 1)
    first, second = report["results"]
    assert first["valid"] is True
    assert first["signature_valid"] is True
    assert first["line"] == 1
    assert first["receipt_nonce"] == allowed_receipt["payload"]["receipt_nonce"]
    assert second["valid"] is False
    assert second["signature_valid"] is True
    assert second["line"] == 2
    assert second["allowed"] is False
    assert second["expectation_failures"] == ["--expect-allowed: expected true, got false"]

    single = _write_json(tmp_path / "one.json", allowed_receipt)
    assert cli_main(["verify-receipt", str(single), "--json", "--pubkey", receiver_keys[1]]) == 0
    single_report = json.loads(capsys.readouterr().out)
    assert single_report["valid"] is True
    assert single_report["checked"] == 1
    assert "line" not in single_report["results"][0]


def test_cli_verify_receipt_input_errors_exit_2(
    issuers: Issuers,
    receiver_keys: tuple[str, str],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    allowed_receipt, _ = _signed_receipts(issuers, receiver_keys)
    good = _write_json(tmp_path / "good.json", allowed_receipt)
    pub = receiver_keys[1]

    malformed = tmp_path / "malformed.json"
    malformed.write_text("{not json", encoding="utf-8")
    not_object = _write_json(tmp_path / "list.json", [allowed_receipt])
    empty_ndjson = tmp_path / "empty.ndjson"
    empty_ndjson.write_text("\n  \n\n", encoding="utf-8")
    bad_line = tmp_path / "bad_line.ndjson"
    bad_line.write_text(json.dumps(allowed_receipt) + "\n{truncated\n", encoding="utf-8")
    bad_keyfile = _write_json(tmp_path / "bad.key", {"signing_key_hex": "00" * 32})

    cases: list[list[str]] = [
        ["verify-receipt", str(tmp_path / "missing.json"), "--pubkey", pub],
        ["verify-receipt", str(malformed), "--pubkey", pub],
        ["verify-receipt", str(not_object), "--pubkey", pub],
        ["verify-receipt", str(malformed), "--ndjson", "--pubkey", pub],
        ["verify-receipt", str(empty_ndjson), "--ndjson", "--pubkey", pub],
        ["verify-receipt", str(bad_line), "--ndjson", "--pubkey", pub],
        ["verify-receipt", str(good), "--pubkey", "not-hex"],
        ["verify-receipt", str(good), "--pubkey", pub[:-2]],
        ["verify-receipt", str(good), "--pubkey-file", str(tmp_path / "nope.pub")],
        ["verify-receipt", str(good), "--pubkey-file", str(bad_keyfile)],
        ["verify-receipt", str(good)],
        ["verify-receipt", str(good), "--pubkey", pub, "--pubkey-file", str(bad_keyfile)],
        ["verify-receipt", str(good), "--pubkey", pub, "--expect-allowed", "maybe"],
        ["verify-receipt", "--pubkey", pub],
    ]
    for argv in cases:
        assert cli_main(argv) == 2, argv
    assert "qadar: error" in capsys.readouterr().err

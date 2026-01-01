"""Production end-to-end tests for Qadar v0.2 Wave-2 integration.

Proves the complete production loop end-to-end:
1. Durable SQLite replay protection across process restarts + signed bilateral
   ExecutionReceipt minting, persistence, verification, and tamper rejection.
2. Zero-downtime ``kid`` key rotation (``<issuer>#<kid>``) and revocation with
   zero silent fallback to the base ``<issuer>`` key.
3. Cross-language hardware WebAuthn P-256 (ES256) flow: real P-256 ECDSA keygen
   & assertion signing (Node.js ``node:crypto``) -> ``WebAuthnApprovalServer``
   (``/api/challenge``, ``/api/register``, ``/api/approve``) -> Rust ``qadar_core``
   P-256 verifier -> ``ActionGuard.verify``, including 1-byte ``state_hash``
   tampering and UV-flag downgrade rejection.
4. Concurrent nonce-commit race fail-closed guard & ``qadar approve`` CLI E2E.
"""

from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

import qadar_core

from qadar import (
    ActionGuard,
    AttestationIssuer,
    InMemoryNonceStore,
    ProofBundle,
    SQLiteNonceStore,
    WebAuthnApprovalServer,
    WebAuthnPolicy,
    compute_webauthn_challenge,
    verify_receipt,
)
from qadar.cli import main as cli_main
from qadar.webauthn import build_approval_payload

NOW_EPOCH = 1_765_000_000
EXP_EPOCH = NOW_EPOCH + 3600


# ===========================================================================
# Helpers — Real P-256 WebAuthn crypto via Node.js ``node:crypto``
# ===========================================================================


def _node_generate_p256_keypair() -> tuple[str, str]:
    """Generate a real P-256 (prime256v1) ECDSA keypair via Node.js ``node:crypto``.

    Returns ``(private_key_pem, public_key_spki_b64url)``.
    """
    script = (
        "const crypto = require('node:crypto');"
        "const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });"
        "const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });"
        "const spkiB64Url = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');"
        "process.stdout.write(JSON.stringify({ privPem, spkiB64Url }));"
    )
    proc = subprocess.run(
        ["node", "-e", script],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    return str(data["privPem"]), str(data["spkiB64Url"])


def _node_sign_webauthn_assertion(
    *,
    private_key_pem: str,
    rp_id: str,
    origin: str,
    challenge: str,
    flags: int = 0x05,
    sign_count: int = 1,
) -> dict[str, str]:
    """Sign a real WebAuthn P-256 (ES256) assertion using Node.js ``node:crypto``.

    Produces standard ASN.1 DER signature over
    ``authenticatorData || SHA-256(clientDataJSON)`` matching browser/Touch ID output.
    """
    script = (
        "const crypto = require('node:crypto');"
        "const cfg = JSON.parse(process.argv[1]);"
        "const rpIdHash = crypto.createHash('sha256').update(cfg.rpId, 'utf8').digest();"
        "const sc = Buffer.alloc(4); sc.writeUInt32BE(cfg.signCount, 0);"
        "const authData = Buffer.concat([rpIdHash, Buffer.from([cfg.flags]), sc]);"
        "const clientDataJSON = JSON.stringify({"
        "  type: 'webauthn.get', challenge: cfg.challenge, origin: cfg.origin, crossOrigin: false"
        "});"
        "const clientDataHash = crypto.createHash('sha256').update(clientDataJSON, 'utf8').digest();"
        "const signedData = Buffer.concat([authData, clientDataHash]);"
        "const sig = crypto.sign('sha256', signedData, cfg.privateKeyPem);"
        "process.stdout.write(JSON.stringify({"
        "  authenticatorDataHex: authData.toString('hex'),"
        "  clientDataJSON,"
        "  signatureHex: sig.toString('hex')"
        "}));"
    )
    payload_arg = json.dumps(
        {
            "privateKeyPem": private_key_pem,
            "rpId": rp_id,
            "origin": origin,
            "challenge": challenge,
            "flags": flags,
            "signCount": sign_count,
        }
    )
    proc = subprocess.run(
        ["node", "-e", script, payload_arg],
        capture_output=True,
        text=True,
        check=True,
    )
    return dict(json.loads(proc.stdout))


def _http_get_json(url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=5) as resp:
        return dict(json.loads(resp.read().decode("utf-8")))


def _http_post_json(url: str, body: dict[str, Any]) -> dict[str, Any]:
    raw = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=raw,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return dict(json.loads(resp.read().decode("utf-8")))


# ===========================================================================
# Test 1 — Durable Restart Replay Protection + Bilateral Signed Receipt
# ===========================================================================


def test_durable_restart_replay_protection_and_bilateral_receipt(tmp_path: Path) -> None:
    """Regression: replay protection and signed bilateral execution receipts
    MUST survive process restart via SQLiteNonceStore, and 1-byte receipt
    tampering MUST fail cryptographic verification.
    """
    db_path = tmp_path / "prod.db"
    ci = AttestationIssuer.generate("ci-runner")
    human = AttestationIssuer.generate("human-approver")
    receiver_sk, receiver_pub = qadar_core.keygen()
    _other_sk, other_pub = qadar_core.keygen()

    trusted = {
        "ci-runner": ci.public_key_hex,
        "human-approver": human.public_key_hex,
    }
    state_hash = "sha256:prod-release-v1"

    bundle = ProofBundle()
    bundle.add(
        ci.attest(
            predicate="tests_passed",
            entity_key="payments",
            state_hash=state_hash,
            run_id="prod-run-1",
            seq=1,
            exp=EXP_EPOCH,
            nonce="nonce-ci-restart-1",
        )
    )
    bundle.add(
        human.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash=state_hash,
            run_id="prod-run-1",
            seq=2,
            exp=EXP_EPOCH,
            nonce="nonce-human-restart-1",
        )
    )

    # Phase 1: Initial process authorizes deploy and persists nonces + signed receipt.
    store1 = SQLiteNonceStore(db_path)
    try:
        guard1 = ActionGuard(
            trusted_issuers=trusted,
            rules="builtin:proof-carrying-deploy",
            nonce_store=store1,
            receiver_id="deploy-srv",
            receiver_signing_key=receiver_sk,
        )
        assert guard1.nonce_store is store1

        verdict1 = guard1.verify(
            tool="deploy.prod",
            entity_key="payments",
            state_hash=state_hash,
            proof=bundle,
            now_epoch=NOW_EPOCH,
            run_id="prod-run-1",
        )
        assert verdict1.allowed is True
        assert verdict1.violations == []
        assert verdict1.rejected_attestations == []
        assert verdict1.accepted_attestation_count == 2
        assert verdict1.receipt is not None

        ok, err = verify_receipt(verdict1.receipt, receiver_pub)
        assert (ok, err) == (True, None)

        rcpt_payload = verdict1.receipt["payload"]
        assert rcpt_payload["receiver_id"] == "deploy-srv"
        assert rcpt_payload["tool"] == "deploy.prod"
        assert rcpt_payload["entity_key"] == "payments"
        assert rcpt_payload["state_hash"] == state_hash
        assert rcpt_payload["allowed"] is True
        assert rcpt_payload["executed_at"] == NOW_EPOCH
        assert len(rcpt_payload["proof_bundle_hash"]) == 64
        assert len(rcpt_payload["verdict_hash"]) == 64

        first_receipt_id = rcpt_payload["receipt_nonce"]
        assert store1.get_receipt(first_receipt_id) == verdict1.receipt
        assert len(store1.list_receipts()) == 1
        assert ("ci-runner", "nonce-ci-restart-1") in guard1.consumed_nonces
        assert ("human-approver", "nonce-human-restart-1") in guard1.consumed_nonces
    finally:
        store1.close()

    # Phase 2: Simulated process restart with brand-new SQLiteNonceStore & ActionGuard.
    store2 = SQLiteNonceStore(db_path)
    try:
        guard2 = ActionGuard(
            trusted_issuers=trusted,
            rules="builtin:proof-carrying-deploy",
            nonce_store=store2,
            receiver_id="deploy-srv",
            receiver_signing_key=receiver_sk,
        )

        # Replaying the exact same proof bundle MUST be rejected across restart!
        replay_verdict = guard2.verify(
            tool="deploy.prod",
            entity_key="payments",
            state_hash=state_hash,
            proof=bundle,
            now_epoch=NOW_EPOCH + 10,
            run_id="prod-run-1",
        )
        assert replay_verdict.allowed is False
        assert len(replay_verdict.rejected_attestations) == 2
        assert all(r.reason == "replay_nonce" for r in replay_verdict.rejected_attestations)
        assert len(replay_verdict.violations) >= 1

        # Denial receipt is also bilaterally signed and verifiable.
        assert replay_verdict.receipt is not None
        assert replay_verdict.receipt["payload"]["allowed"] is False
        assert verify_receipt(replay_verdict.receipt, receiver_pub) == (True, None)

        # Original signed ExecutionReceipt is STILL retrievable via list_receipts() & verifies!
        all_receipts = store2.list_receipts()
        assert len(all_receipts) == 2
        matching = [r for r in all_receipts if r["payload"]["receipt_nonce"] == first_receipt_id]
        assert len(matching) == 1
        persisted_receipt = matching[0]
        assert persisted_receipt == verdict1.receipt
        assert verify_receipt(persisted_receipt, receiver_pub) == (True, None)

        # Wrong public key fails closed.
        bad_key_ok, bad_key_err = verify_receipt(persisted_receipt, other_pub)
        assert bad_key_ok is False
        assert bad_key_err is not None

        # Tampering 1 byte of the receipt payload fails verify_receipt fail-closed.
        tampered_payload = copy.deepcopy(persisted_receipt)
        tampered_payload["payload"]["state_hash"] = "sha256:prod-release-v2"
        t_ok, t_err = verify_receipt(tampered_payload, receiver_pub)
        assert t_ok is False
        assert t_err is not None

        # Tampering 1 nibble of signature_hex fails verify_receipt fail-closed.
        tampered_sig = copy.deepcopy(persisted_receipt)
        orig_sig = tampered_sig["signature_hex"]
        flipped = ("0" if orig_sig[0] != "0" else "1") + orig_sig[1:]
        tampered_sig["signature_hex"] = flipped
        s_ok, s_err = verify_receipt(tampered_sig, receiver_pub)
        assert s_ok is False
        assert s_err is not None
    finally:
        store2.close()


# ===========================================================================
# Test 2 — kid Key Rotation & Revocation (Zero Silent Fallback)
# ===========================================================================


def test_kid_key_rotation_and_revocation_no_silent_fallback() -> None:
    """Regression: zero-downtime key rotation via ``<issuer>#<kid>`` MUST accept
    overlapping keys during rollover, and revoking ``<issuer>#k1`` MUST reject
    ``kid="k1"`` with ``unknown_issuer`` even when base ``<issuer>`` is present.
    """
    ci_k1 = AttestationIssuer.generate("ci-runner")
    ci_k2 = AttestationIssuer.generate("ci-runner")
    human = AttestationIssuer.generate("human-approver")

    state_hash = "sha256:rotate-sha-001"

    att_no_kid = ci_k1.attest(
        predicate="tests_passed",
        entity_key="payments",
        state_hash=state_hash,
        run_id="rot-0",
        seq=1,
        exp=EXP_EPOCH,
        nonce="n-nokid",
    )
    assert "kid" not in att_no_kid

    att_k1 = ci_k1.attest(
        predicate="tests_passed",
        entity_key="payments",
        state_hash=state_hash,
        run_id="rot-1",
        seq=1,
        exp=EXP_EPOCH,
        nonce="n-k1-1",
        kid="k1",
    )
    att_k2 = ci_k2.attest(
        predicate="tests_passed",
        entity_key="payments",
        state_hash=state_hash,
        run_id="rot-2",
        seq=1,
        exp=EXP_EPOCH,
        nonce="n-k2-1",
        kid="k2",
    )
    assert att_k1["kid"] == "k1"
    assert att_k2["kid"] == "k2"

    # Overlapping rollover window: both ci-runner#k1 and ci-runner#k2 pinned.
    overlap_guard = ActionGuard(
        trusted_issuers={
            "ci-runner#k1": ci_k1.public_key_hex,
            "ci-runner#k2": ci_k2.public_key_hex,
            "human-approver": human.public_key_hex,
        },
        rules="builtin:proof-carrying-deploy",
    )

    h1 = human.attest(
        predicate="human_approved",
        entity_key="payments",
        state_hash=state_hash,
        run_id="rot-1",
        seq=2,
        exp=EXP_EPOCH,
        nonce="n-h1",
    )
    v_k1 = overlap_guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=state_hash,
        proof=ProofBundle([att_k1, h1]),
        now_epoch=NOW_EPOCH,
    )
    assert v_k1.allowed is True
    assert v_k1.accepted_attestation_count == 2

    h2 = human.attest(
        predicate="human_approved",
        entity_key="payments",
        state_hash=state_hash,
        run_id="rot-2",
        seq=2,
        exp=EXP_EPOCH,
        nonce="n-h2",
    )
    v_k2 = overlap_guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=state_hash,
        proof=ProofBundle([att_k2, h2]),
        now_epoch=NOW_EPOCH,
    )
    assert v_k2.allowed is True
    assert v_k2.accepted_attestation_count == 2

    # Post-revocation: remove "ci-runner#k1", intentionally keeping base
    # "ci-runner" -> ci_k1.public_key_hex AND "ci-runner#k2" -> ci_k2.public_key_hex.
    revoked_guard = ActionGuard(
        trusted_issuers={
            "ci-runner": ci_k1.public_key_hex,
            "ci-runner#k2": ci_k2.public_key_hex,
            "human-approver": human.public_key_hex,
        },
        rules="builtin:proof-carrying-deploy",
    )

    att_k1_revoked = ci_k1.attest(
        predicate="tests_passed",
        entity_key="payments",
        state_hash=state_hash,
        run_id="rot-3",
        seq=1,
        exp=EXP_EPOCH,
        nonce="n-k1-revoked",
        kid="k1",
    )
    h3 = human.attest(
        predicate="human_approved",
        entity_key="payments",
        state_hash=state_hash,
        run_id="rot-3",
        seq=2,
        exp=EXP_EPOCH,
        nonce="n-h3",
    )
    v_revoked = revoked_guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=state_hash,
        proof=ProofBundle([att_k1_revoked, h3]),
        now_epoch=NOW_EPOCH,
    )
    assert v_revoked.allowed is False
    assert len(v_revoked.rejected_attestations) == 1
    assert v_revoked.rejected_attestations[0].reason == "unknown_issuer"
    assert v_revoked.rejected_attestations[0].issuer == "ci-runner"

    # Meanwhile kid="k2" continues to succeed cleanly!
    att_k2_active = ci_k2.attest(
        predicate="tests_passed",
        entity_key="payments",
        state_hash=state_hash,
        run_id="rot-4",
        seq=1,
        exp=EXP_EPOCH,
        nonce="n-k2-active",
        kid="k2",
    )
    h4 = human.attest(
        predicate="human_approved",
        entity_key="payments",
        state_hash=state_hash,
        run_id="rot-4",
        seq=2,
        exp=EXP_EPOCH,
        nonce="n-h4",
    )
    v_active = revoked_guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=state_hash,
        proof=ProofBundle([att_k2_active, h4]),
        now_epoch=NOW_EPOCH,
    )
    assert v_active.allowed is True
    assert v_active.violations == []


# ===========================================================================
# Test 3 — Cross-Language WebAuthn P-256 (ES256) Hardware Flow End-to-End
# ===========================================================================


def test_cross_language_webauthn_p256_hardware_flow_end_to_end() -> None:
    """Regression: real P-256 ECDSA keypair & WebAuthn assertion (Node.js)
    registered and approved through ``WebAuthnApprovalServer`` MUST verify inside
    Rust ``qadar_core`` via ``ActionGuard``, while 1-byte ``state_hash``
    tampering or clearing the UV biometric flag (0x01 vs 0x05) MUST fail closed.
    """
    ci = AttestationIssuer.generate("ci-runner")
    priv_pem, spki_b64url = _node_generate_p256_keypair()
    state_hash = "sha256:hw-approved-commit-a1b2c3"

    human_payload = build_approval_payload(
        issuer="human-approver",
        predicate="human_approved",
        entity_key="payments",
        state_hash=state_hash,
        run_id="hw-run-1",
        seq=2,
        exp=EXP_EPOCH,
        nonce="hw-nonce-001",
    )

    # Cross-language challenge parity between Python and Rust qadar_core.
    py_challenge = compute_webauthn_challenge(human_payload)
    rs_challenge = qadar_core.payload_challenge_b64url_py(json.dumps(human_payload))
    assert py_challenge == rs_challenge

    with WebAuthnApprovalServer(human_payload, host="127.0.0.1", port=0) as server:
        server_url = server.url
        base_url = f"http://127.0.0.1:{server.port}"

        # 1. Fetch challenge from HTTP server.
        ch_resp = _http_get_json(f"{base_url}/api/challenge")
        assert ch_resp["challenge"] == rs_challenge

        # 2. Register real P-256 SPKI DER key -> get uncompressed 65-byte SEC1 hex.
        reg_resp = _http_post_json(
            f"{base_url}/api/register",
            {
                "credentialId": "touchid-cred-1",
                "publicKeySpkiB64Url": spki_b64url,
            },
        )
        sec1_pubkey_hex = reg_resp["publicKeySec1Hex"]
        assert sec1_pubkey_hex.startswith("04")
        assert len(sec1_pubkey_hex) == 130

        # 3. Sign real WebAuthn P-256 assertion with UP | UV flags (0x05).
        assertion = _node_sign_webauthn_assertion(
            private_key_pem=priv_pem,
            rp_id="localhost",
            origin=server_url,
            challenge=ch_resp["challenge"],
            flags=0x05,
            sign_count=1,
        )

        # 4. Submit assertion to POST /api/approve.
        approve_resp = _http_post_json(
            f"{base_url}/api/approve",
            {
                "authenticatorDataHex": assertion["authenticatorDataHex"],
                "clientDataJSON": assertion["clientDataJSON"],
                "signatureHex": assertion["signatureHex"],
                "kid": "touchid-1",
            },
        )
        assert approve_resp["status"] == "approved"

        hw_envelope = server.wait_for_approval(timeout=5.0)
        assert hw_envelope is not None
        assert hw_envelope["alg"] == "webauthn-es256"
        assert hw_envelope["kid"] == "touchid-1"

    ci_att_missing_policy = ci.attest(
        predicate="tests_passed",
        entity_key="payments",
        state_hash=state_hash,
        run_id="hw-run-0",
        seq=1,
        exp=EXP_EPOCH,
        nonce="ci-nonce-hw-nopolicy",
    )

    # 4b. Fail-closed: omitting webauthn_policy MUST reject webauthn-es256 attestations!
    guard_no_policy = ActionGuard(
        trusted_issuers={
            "ci-runner": ci.public_key_hex,
            "human-approver#touchid-1": sec1_pubkey_hex,
        },
        rules="builtin:proof-carrying-deploy",
    )
    verdict_no_policy = guard_no_policy.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=state_hash,
        proof=ProofBundle([ci_att_missing_policy, hw_envelope]),
        now_epoch=NOW_EPOCH,
    )
    assert verdict_no_policy.allowed is False
    assert len(verdict_no_policy.rejected_attestations) == 1
    assert "WebAuthnPolicy" in verdict_no_policy.rejected_attestations[0].reason

    # 5. Verify hybrid Ed25519 (CI) + WebAuthn P-256 (Human) bundle in ActionGuard!
    guard = ActionGuard(
        trusted_issuers={
            "ci-runner": ci.public_key_hex,
            "human-approver#touchid-1": sec1_pubkey_hex,
        },
        rules="builtin:proof-carrying-deploy",
        webauthn_policy=WebAuthnPolicy(
            expected_rp_id="localhost",
            expected_origins=[server_url],
        ),
    )

    ci_att = ci.attest(
        predicate="tests_passed",
        entity_key="payments",
        state_hash=state_hash,
        run_id="hw-run-1",
        seq=1,
        exp=EXP_EPOCH,
        nonce="ci-nonce-hw-1",
    )

    verdict_ok = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=state_hash,
        proof=ProofBundle([ci_att, hw_envelope]),
        now_epoch=NOW_EPOCH,
    )
    assert verdict_ok.allowed is True
    assert verdict_ok.violations == []
    assert verdict_ok.rejected_attestations == []
    assert verdict_ok.accepted_attestation_count == 2

    # 6. Tampering 1 byte of state_hash MUST fail closed inside Rust P-256 verifier.
    tampered_state_hash = "sha256:hw-approved-commit-a1b2c4"
    tampered_hw = copy.deepcopy(hw_envelope)
    tampered_hw["payload"]["state_hash"] = tampered_state_hash
    tampered_hw["payload"]["nonce"] = "hw-nonce-tampered"
    ci_att_tampered = ci.attest(
        predicate="tests_passed",
        entity_key="payments",
        state_hash=tampered_state_hash,
        run_id="hw-run-2",
        seq=1,
        exp=EXP_EPOCH,
        nonce="ci-nonce-hw-2",
    )
    verdict_tampered = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=tampered_state_hash,
        proof=ProofBundle([ci_att_tampered, tampered_hw]),
        now_epoch=NOW_EPOCH,
    )
    assert verdict_tampered.allowed is False
    assert len(verdict_tampered.rejected_attestations) == 1
    assert verdict_tampered.rejected_attestations[0].issuer == "human-approver"

    # 7. Flipping UV flag OFF (flags = 0x01: UP only, no biometric/PIN) MUST fail closed!
    no_uv_payload = build_approval_payload(
        issuer="human-approver",
        predicate="human_approved",
        entity_key="payments",
        state_hash=state_hash,
        run_id="hw-run-3",
        seq=2,
        exp=EXP_EPOCH,
        nonce="hw-nonce-nouv",
    )
    no_uv_challenge = compute_webauthn_challenge(no_uv_payload)
    no_uv_assertion = _node_sign_webauthn_assertion(
        private_key_pem=priv_pem,
        rp_id="localhost",
        origin=server_url,
        challenge=no_uv_challenge,
        flags=0x01,  # UP set, UV OFF!
        sign_count=2,
    )
    no_uv_envelope = {
        "alg": "webauthn-es256",
        "kid": "touchid-1",
        "payload": no_uv_payload,
        "signature_hex": no_uv_assertion["signatureHex"],
        "webauthn": {
            "authenticator_data_hex": no_uv_assertion["authenticatorDataHex"],
            "client_data_json": no_uv_assertion["clientDataJSON"],
            "signature_hex": no_uv_assertion["signatureHex"],
        },
    }
    ci_att_nouv = ci.attest(
        predicate="tests_passed",
        entity_key="payments",
        state_hash=state_hash,
        run_id="hw-run-3",
        seq=1,
        exp=EXP_EPOCH,
        nonce="ci-nonce-hw-3",
    )
    verdict_nouv = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=state_hash,
        proof=ProofBundle([ci_att_nouv, no_uv_envelope]),
        now_epoch=NOW_EPOCH,
    )
    assert verdict_nouv.allowed is False
    assert len(verdict_nouv.rejected_attestations) == 1
    assert "User Verification" in verdict_nouv.rejected_attestations[0].reason


# ===========================================================================
# Test 4 — Concurrent Replay Race Fail-Closed & verify_receipt Edge Cases
# ===========================================================================


def test_concurrent_nonce_race_fails_closed_and_verify_receipt_edge_cases() -> None:
    """Regression: if another thread/process commits a nonce between
    ``all_active()`` and ``record()``, ``ActionGuard.verify`` MUST fail closed
    with ``replay_nonce`` and never allow the racing call.
    """

    class RacingNonceStore(InMemoryNonceStore):
        def record(
            self,
            issuer: str,
            nonce: str,
            exp_epoch: int,
            now_epoch: int | None = None,
        ) -> bool:
            # Simulate a concurrent writer winning the INSERT OR IGNORE race.
            return False

    ci = AttestationIssuer.generate("ci-runner")
    human = AttestationIssuer.generate("human-approver")
    receiver_sk, receiver_pub = qadar_core.keygen()

    guard = ActionGuard(
        trusted_issuers={
            "ci-runner": ci.public_key_hex,
            "human-approver": human.public_key_hex,
        },
        rules="builtin:proof-carrying-deploy",
        nonce_store=RacingNonceStore(),
        receiver_id="race-srv",
        receiver_signing_key=receiver_sk,
    )
    bundle = ProofBundle(
        [
            ci.attest(
                predicate="tests_passed",
                entity_key="payments",
                state_hash="sha:race",
                run_id="r-race",
                seq=1,
                exp=EXP_EPOCH,
                nonce="race-ci",
            ),
            human.attest(
                predicate="human_approved",
                entity_key="payments",
                state_hash="sha:race",
                run_id="r-race",
                seq=2,
                exp=EXP_EPOCH,
                nonce="race-human",
            ),
        ]
    )

    verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:race",
        proof=bundle,
        now_epoch=NOW_EPOCH,
    )
    assert verdict.allowed is False
    assert any(r.reason == "replay_nonce" for r in verdict.rejected_attestations)
    assert any(v.rule_id == "replay_protection" for v in verdict.violations)
    assert verdict.receipt is not None
    assert verdict.receipt["payload"]["allowed"] is False
    assert verify_receipt(verdict.receipt, receiver_pub) == (True, None)

    # verify_receipt fail-closed edge cases.
    assert verify_receipt("not-a-dict", receiver_pub)[0] is False  # type: ignore[arg-type]
    assert verify_receipt(verdict.receipt, "")[0] is False
    assert verify_receipt({"bad": object()}, receiver_pub)[0] is False


# ===========================================================================
# Test 5 — CLI ``qadar approve`` End-to-End (Approval, Timeout, Bad Args)
# ===========================================================================


def test_cli_approve_bad_args_and_timeout(tmp_path: Path) -> None:
    """Regression: ``qadar approve`` exits 2 on invalid args and exits 1 on timeout."""
    assert (
        cli_main(
            [
                "approve",
                "--issuer",
                "human-approver",
                "--predicate",
                "human_approved",
                "--entity",
                "payments",
                "--state-hash",
                "sha256:abc",
                "--ttl",
                "0",
            ]
        )
        == 2
    )
    assert (
        cli_main(
            [
                "approve",
                "--issuer",
                "human-approver",
                "--predicate",
                "human_approved",
                "--entity",
                "payments",
                "--state-hash",
                "sha256:abc",
                "--timeout",
                "0",
            ]
        )
        == 2
    )
    assert (
        cli_main(
            [
                "approve",
                "--issuer",
                "human-approver",
                "--predicate",
                "human_approved",
                "--entity",
                "payments",
                "--state-hash",
                "sha256:abc",
                "--kid",
                "   ",
            ]
        )
        == 2
    )

    rc_timeout = cli_main(
        [
            "approve",
            "--issuer",
            "human-approver",
            "--predicate",
            "human_approved",
            "--entity",
            "payments",
            "--state-hash",
            "sha256:timeout-test",
            "--port",
            "0",
            "--timeout",
            "0.15",
            "--out",
            str(tmp_path / "never-written.json"),
        ]
    )
    assert rc_timeout == 1
    assert not (tmp_path / "never-written.json").exists()


def test_cli_approve_end_to_end_with_hardware_signature(tmp_path: Path) -> None:
    """Regression: ``python -m qadar.cli approve`` starts ``WebAuthnApprovalServer``,
    prints ``http://127.0.0.1:<port>/`` + challenge, writes a verifiable
    ``alg: "webauthn-es256"`` attestation into ``--out``, and exits 0.
    """
    priv_pem, spki_b64url = _node_generate_p256_keypair()
    out_bundle = tmp_path / "bundle.json"
    state_hash = "sha256:cli-approve-e2e"

    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "qadar.cli",
            "approve",
            "--issuer",
            "human-approver",
            "--predicate",
            "human_approved",
            "--entity",
            "payments",
            "--state-hash",
            state_hash,
            "--kid",
            "touchid-cli",
            "--run-id",
            "cli-hw-run",
            "--seq",
            "2",
            "--ttl",
            "600",
            "--port",
            "0",
            "--timeout",
            "15",
            "--out",
            str(out_bundle),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stderr is not None
        url_line = proc.stderr.readline()
        challenge_line = proc.stderr.readline()

        url_match = re.search(r"http://127\.0\.0\.1:(\d+)/", url_line)
        assert url_match is not None, f"Unexpected stderr url line: {url_line!r}"
        port = int(url_match.group(1))
        base_url = f"http://127.0.0.1:{port}"

        ch_match = re.search(r"Challenge:\s*([A-Za-z0-9_-]+)", challenge_line)
        assert ch_match is not None, f"Unexpected stderr challenge line: {challenge_line!r}"
        challenge = ch_match.group(1)

        reg_resp = _http_post_json(
            f"{base_url}/api/register",
            {
                "credentialId": "cli-cred-1",
                "publicKeySpkiB64Url": spki_b64url,
            },
        )
        sec1_hex = reg_resp["publicKeySec1Hex"]

        assertion = _node_sign_webauthn_assertion(
            private_key_pem=priv_pem,
            rp_id="localhost",
            origin=f"http://localhost:{port}",
            challenge=challenge,
            flags=0x05,
            sign_count=1,
        )
        _http_post_json(
            f"{base_url}/api/approve",
            {
                "authenticatorDataHex": assertion["authenticatorDataHex"],
                "clientDataJSON": assertion["clientDataJSON"],
                "signatureHex": assertion["signatureHex"],
                "kid": "ignored-overridden-by-cli-flag",
            },
        )

        stdout, stderr_rest = proc.communicate(timeout=10)
        assert proc.returncode == 0, f"CLI failed ({proc.returncode}): {stderr_rest}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    summary = json.loads(stdout)
    assert summary["approved"] is True
    assert summary["challenge"] == challenge
    assert summary["out"] == str(out_bundle)
    assert summary["attestation"]["alg"] == "webauthn-es256"
    assert summary["attestation"]["kid"] == "touchid-cli"
    assert summary["registered_public_key_sec1_hex"] == sec1_hex

    # Verify the written --out bundle verifies inside ActionGuard alongside CI attestation!
    ci = AttestationIssuer.generate("ci-runner")
    now = int(time.time())
    loaded_bundle = ProofBundle.from_json(out_bundle.read_text(encoding="utf-8"))
    assert len(loaded_bundle) == 1
    loaded_bundle.add(
        ci.attest(
            predicate="tests_passed",
            entity_key="payments",
            state_hash=state_hash,
            run_id="cli-hw-run",
            seq=1,
            exp=now + 600,
            nonce="ci-cli-nonce-1",
        )
    )

    guard = ActionGuard(
        trusted_issuers={
            "ci-runner": ci.public_key_hex,
            "human-approver#touchid-cli": sec1_hex,
        },
        rules="builtin:proof-carrying-deploy",
        webauthn_policy=WebAuthnPolicy(
            expected_rp_id="localhost",
            expected_origins=[f"http://localhost:{port}"],
        ),
    )
    verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=state_hash,
        proof=loaded_bundle,
        now_epoch=now,
    )
    assert verdict.allowed is True
    assert verdict.violations == []
    assert verdict.accepted_attestation_count == 2

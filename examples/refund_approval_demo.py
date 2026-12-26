"""End-to-end demo: PCAA v0.2 Refund Guard (action_hash, audience binding, max_ttl_secs).

Demonstrates how Qadar stops a prompt-injected agent from:
1. Swapping refund parameters ($5 approved -> $50,000 requested) via `match_action_hash=True`.
2. Reusing an unscoped wildcard approval (`action_hash=""`) against a strict refund rule.
3. Replaying a staging approval against the production billing service (`expected_aud`).
4. Submitting an over-long 1-year approval against a bounded TTL policy (`max_ttl_secs=300`).
5. Replaying a consumed single-use approval (`SQLiteNonceStore` atomic replay guard).

Run directly:
    python examples/refund_approval_demo.py
"""

from __future__ import annotations

import tempfile
import time
from pathlib import Path

from qadar import (
    ActionGuard,
    AttestationIssuer,
    ProofBundle,
    ProofRejectedError,
    SQLiteNonceStore,
    compute_action_hash,
)

PROD_AUD = "https://billing.prod.internal"
STAGING_AUD = "https://billing.staging.internal"


def refund_hash(order_id: str, amount_cents: int, currency: str) -> str:
    return compute_action_hash(
        {
            "amount_cents": amount_cents,
            "currency": currency,
            "order_id": order_id,
        }
    )


def main() -> None:
    now = int(time.time())
    approver = AttestationIssuer.generate("human-approver")

    with tempfile.TemporaryDirectory() as tmpdir:
        store = SQLiteNonceStore(Path(tmpdir) / "refund_nonces.db")
        guard = ActionGuard(
            trusted_issuers={"human-approver": approver.public_key_hex},
            rules="builtin:proof-carrying-refund",
            nonce_store=store,
            expected_aud=PROD_AUD,
            max_ttl_secs=300,
        )

        @guard.require_proof(
            tool="billing.refund",
            entity=lambda order_id, amount_cents, currency: order_id,
            action_hash=refund_hash,
            now_epoch=lambda: now,
        )
        def issue_refund(order_id: str, amount_cents: int, currency: str = "USD") -> str:
            return f"REFUNDED {order_id}: {amount_cents / 100:.2f} {currency}"

        # 1. Parameter-swap attack: human approved $5.00, agent tries $50,000.00.
        proof_5usd = ProofBundle(
            [
                approver.attest(
                    predicate="human_approved",
                    entity_key="ORD-99",
                    action_hash=refund_hash("ORD-99", 500, "USD"),
                    aud=PROD_AUD,
                    run_id="demo-1",
                    seq=1,
                    exp=now + 120,
                    nonce="n-swap-5usd",
                )
            ]
        )
        try:
            issue_refund("ORD-99", 5_000_000, "USD", proof=proof_5usd)
            raise AssertionError("Parameter-swap attack MUST be rejected")
        except ProofRejectedError as exc:
            print(f"[BLOCKED] $5 -> $50,000 parameter swap: {exc}")

        # 2. Wildcard action_hash="" bypass: rejected by match_action_hash=True.
        proof_wildcard = ProofBundle(
            [
                approver.attest(
                    predicate="human_approved",
                    entity_key="ORD-99",
                    action_hash="",
                    aud=PROD_AUD,
                    run_id="demo-2",
                    seq=1,
                    exp=now + 120,
                    nonce="n-wildcard",
                )
            ]
        )
        try:
            issue_refund("ORD-99", 500, "USD", proof=proof_wildcard)
            raise AssertionError("Wildcard action_hash MUST be rejected")
        except ProofRejectedError as exc:
            print(f"[BLOCKED] Wildcard action_hash='': {exc}")

        # 3. Cross-environment replay: staging approval submitted to prod receiver.
        proof_staging = ProofBundle(
            [
                approver.attest(
                    predicate="human_approved",
                    entity_key="ORD-99",
                    action_hash=refund_hash("ORD-99", 500, "USD"),
                    aud=STAGING_AUD,
                    run_id="demo-3",
                    seq=1,
                    exp=now + 120,
                    nonce="n-staging",
                )
            ]
        )
        try:
            issue_refund("ORD-99", 500, "USD", proof=proof_staging)
            raise AssertionError("Staging-to-prod replay MUST be rejected")
        except ProofRejectedError as exc:
            print(f"[BLOCKED] Staging -> Prod audience replay: {exc}")

        # 4. Excessive TTL: 1-year approval rejected against max_ttl_secs=300.
        proof_long_ttl = ProofBundle(
            [
                approver.attest(
                    predicate="human_approved",
                    entity_key="ORD-99",
                    action_hash=refund_hash("ORD-99", 500, "USD"),
                    aud=PROD_AUD,
                    run_id="demo-4",
                    seq=1,
                    exp=now + 31_536_000,
                    nonce="n-long-ttl",
                )
            ]
        )
        try:
            issue_refund("ORD-99", 500, "USD", proof=proof_long_ttl)
            raise AssertionError("Excessive TTL MUST be rejected")
        except ProofRejectedError as exc:
            print(f"[BLOCKED] 1-year TTL against 300s cap: {exc}")

        # 5. Legitimate $5.00 refund with exact action_hash, prod aud, 120s TTL -> ALLOWED.
        result = issue_refund("ORD-99", 500, "USD", proof=proof_5usd)
        print(f"[ALLOWED] Exact bound refund: {result}")

        # 6. Replay of the consumed $5.00 proof -> BLOCKED.
        try:
            issue_refund("ORD-99", 500, "USD", proof=proof_5usd)
            raise AssertionError("Consumed proof replay MUST be rejected")
        except ProofRejectedError as exc:
            print(f"[BLOCKED] Consumed proof replay: {exc}")

        store.close()


if __name__ == "__main__":
    main()

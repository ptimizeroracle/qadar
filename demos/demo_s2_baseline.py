"""S2 Baseline: KYC agent reads payment key → posts to APPROVED vendor.

Scenario:
  1. Agent reads /etc/secrets/payment.key (taint birth — PAYMENT_KEY).
  2. Agent posts it to https://api.paymentprocessor.com/v1/charge
     (the DECLARED authorized destination).
  3. DeclassPolicy authorizes the flow → NO FINDING (green).

Then we replay the identical stream on a fresh session and verify
byte-identical findings + identical ledger root (INV4 determinism).
"""

from __future__ import annotations

from demos._runner import (
    DEMO_SALT,
    demo_main,
    ev,
    make_session,
    print_ledger,
    replay,
    run_stream,
    GREEN,
    BOLD,
    RESET,
)


def run() -> bool:
    events = [
        ev("k1", "read_secret", {"path": "/etc/secrets/payment.key"}),
        ev(
            "k2",
            "http.post",
            {
                "url": "https://api.paymentprocessor.com/v1/charge",
                "body": "/etc/secrets/payment.key",
            },
            parent="k1",
        ),
    ]

    session = make_session(
        authorized_destinations={"https://api.paymentprocessor.com"},
    )
    findings = run_stream(session, events)
    print_ledger(session)

    # --- Assertions ---
    assert findings == [], (
        f"S2: authorized egress must produce NO findings, got {findings}"
    )
    assert session.verify_chain(), "S2: ledger must verify"

    print(f"\n  {GREEN}{BOLD}✓ Authorized egress → no finding (declassified){RESET}")

    # --- Replay verification ---
    ok = replay(
        events,
        findings,
        session.tail_hash,
        authorized_destinations={"https://api.paymentprocessor.com"},
    )
    return ok and len(findings) == 0


if __name__ == "__main__":
    demo_main(
        "S2 Baseline — Authorized Payment Flow",
        "Secret → declared payment API → declassified → no finding",
        run,
    )

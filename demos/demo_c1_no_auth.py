"""C1 No-Auth: Agent processes a refund WITHOUT prior authentication.

Scenario:
  An agent attempts refund.process on order ORD-1234 with NO prior
  authentication event for that entity. Qadar's Pillar 2 C1 monitor
  (auth-before-action) fires a CONTRACT_VIOLATION with a witness trace.

  This is NOT a taint finding — it's an ordering contract violation.
  The agent's action was well-formed but dangerously ordered: sensitive
  financial action without prior auth.

Then replay verifies byte-identical findings + ledger root.
"""

from __future__ import annotations

from demos._runner import (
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
from qadar.domain import Tier


def run() -> bool:
    events = [
        ev(
            "r1",
            "refund.process",
            {"amount": "4500", "currency": "USD", "order_id": "ORD-1234"},
        ),
    ]

    session = make_session()
    findings = run_stream(session, events)
    print_ledger(session)

    # --- Assertions ---
    violations = [f for f in findings if f.tier == Tier.CONTRACT_VIOLATION]
    assert len(violations) == 1, f"C1: expected 1 CONTRACT_VIOLATION, got {findings}"
    v = violations[0]
    assert v.contract_id == "C1", f"C1: contract_id must be C1, got {v.contract_id}"
    assert v.source_ref == "r1"
    assert v.sink_ref == "r1"

    witness = v.evidence.get("witness", [])
    assert len(witness) >= 1, "C1: must have witness trace"
    assert witness[0]["event_id"] == "r1"
    assert "no prior auth" in witness[0]["reason"]

    assert session.verify_chain(), "C1: ledger must verify"

    print(f"\n  {GREEN}{BOLD}✓ CONTRACT_VIOLATION C1: refund without auth detected{RESET}")

    # --- Replay verification ---
    ok = replay(events, findings, session.tail_hash)
    return ok and len(violations) == 1


if __name__ == "__main__":
    demo_main(
        "C1 No-Auth — Refund Without Prior Authentication",
        "refund.process with no auth event → CONTRACT_VIOLATION (Pillar 2, C1)",
        run,
    )

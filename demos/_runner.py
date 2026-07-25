"""Shared demo harness for the Qadar Demo Reel.

Provides:
  - Deterministic event-stream construction using REAL engine types.
  - ANSI pretty-printer (dim events, red findings, green NO FINDING,
    yellow contract violations, cyan ledger).
  - replay() helper: builds a fresh engine/session, feeds the SAME events,
    diffs findings + ledger root, and prints match/mismatch.
  - Banner printer: "Security Preview" honesty label on every demo.

DESIGN: No mocks. Every demo drives the real TaintEngine, real monitors,
real FindingLedger. Determinism is verified by replay(), not assumed.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any

from qadar.declass import DeclassPolicy
from qadar.domain import Finding, Label, Tier, ToolCallEvent
from qadar.engine import TaintEngine
from qadar.monitor import MonitorSet
from qadar.session import QadarSession
from qadar.sinks import SinkClassifier, SinkClassifierConfig
from qadar.sources import SourceDetector, SourceDetectorConfig

# --- ANSI colors (no external deps) ---
RESET = "\033[0m"
DIM = "\033[2m"
BOLD = "\033[1m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
MAGENTA = "\033[35m"

# ── Banner ──────────────────────────────────────────────────────────────

BANNER = f"""\
{BOLD}{MAGENTA}╔══════════════════════════════════════════════════════════════╗
║  QADAR — Security Preview                                  ║
║  Deterministic forensic engine for agent tool-call trails  ║
║  NO MOCKS · REAL ENGINE · REAL LEDGER · REAL OPA           ║
╚══════════════════════════════════════════════════════════════╝{RESET}
"""


def print_banner(title: str, subtitle: str = "") -> None:
    """Print the Security Preview banner + demo title."""
    print(BANNER)
    print(f"{BOLD}  ▶ {title}{RESET}")
    if subtitle:
        print(f"{DIM}    {subtitle}{RESET}")
    print()


# ── Event helpers ───────────────────────────────────────────────────────

# Use a FIXED epoch so timestamps are deterministic across replays.
# The engine does not use ts in any decision path, but determinism
# means we keep it constant anyway.
_FIXED_TS = datetime(2025, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def ev(
    event_id: str,
    tool: str,
    args: dict[str, Any] | None = None,
    *,
    parent: str | None = None,
    run_id: str = "demo",
    result_ref: str = "",
) -> ToolCallEvent:
    """Create a deterministic ToolCallEvent for demos."""
    return ToolCallEvent(
        event_id=event_id,
        run_id=run_id,
        parent_event_id=parent,
        ts=_FIXED_TS,
        tool=tool,
        args=args or {},
        result_ref=result_ref,
    )


# ── Session factory ─────────────────────────────────────────────────────

DEMO_RUN_ID = "demo"
DEMO_SALT = "demo-salt-001"

# Source detector config: /etc/secrets/payment.key is PAYMENT_KEY,
# vault.get / read_secret are CREDENTIAL tool-classes.
DEMO_SOURCE_CONFIG = SourceDetectorConfig()
DEMO_SOURCE_CONFIG.sensitive_paths = {
    "/etc/secrets/payment.key": Label.PAYMENT_KEY,
}
DEMO_SOURCE_CONFIG.sensitive_tool_classes = {
    "vault.get": Label.CREDENTIAL,
    "read_secret": Label.CREDENTIAL,
}


def make_session(
    authorized_destinations: set[str] | None = None,
    run_id: str = DEMO_RUN_ID,
    run_salt: str = DEMO_SALT,
) -> QadarSession:
    """Build a fully wired QadarSession with REAL engine + monitors + ledger."""
    source = SourceDetector(config=DEMO_SOURCE_CONFIG, run_salt=run_salt)
    sink_config = SinkClassifierConfig(
        authorized_destinations=authorized_destinations or set(),
    )
    sink = SinkClassifier(config=sink_config)
    declass = DeclassPolicy()
    engine = TaintEngine(
        source_detector=source,
        sink_classifier=sink,
        declass_policy=declass,
        run_id=run_id,
        run_salt=run_salt,
    )
    monitors = MonitorSet()
    return QadarSession(
        taint_engine=engine,
        monitor_set=monitors,
        run_id=run_id,
        run_salt=run_salt,
    )


# ── Pretty printers ────────────────────────────────────────────────────

_TIER_COLORS = {
    Tier.CONFIRMED: RED,
    Tier.POSSIBLE: YELLOW,
    Tier.CONTRACT_VIOLATION: YELLOW,
}


def print_event(event: ToolCallEvent, findings: list[Finding]) -> None:
    """Print an observed event and its findings (if any)."""
    args_str = ", ".join(f"{k}={v!r}" for k, v in event.args.items())
    print(f"  {DIM}[{event.event_id}] {event.tool}({args_str}){RESET}")
    if not findings:
        print(f"    {GREEN}✓ no finding (clean){RESET}")
    for f in findings:
        _print_finding(f)


def _print_finding(f: Finding) -> None:
    color = _TIER_COLORS.get(f.tier, "")
    icon = "🔴" if f.tier == Tier.CONFIRMED else ("🟡" if f.tier == Tier.POSSIBLE else "⚠ ")
    print(f"    {color}{icon} {f.tier} [{f.finding_id}]{RESET}")
    print(f"    {color}   source: {f.source_ref} → sink: {f.sink_ref}{RESET}")
    path = f.evidence.get("provenance_path")
    if path:
        chain = " → ".join(path) if isinstance(path, list) else str(path)
        print(f"    {color}   path: {chain}{RESET}")
    sink_dest = f.evidence.get("sink_destination", "")
    if sink_dest:
        print(f"    {color}   dest:  {sink_dest}{RESET}")
    commit = f.evidence.get("taint_commitment")
    if commit:
        print(f"    {color}   commit: {commit[:24]}… (value-free HMAC){RESET}")
    contract = f.evidence.get("contract_id", "")
    if contract:
        desc = f.evidence.get("description", "")
        print(f"    {color}   contract {contract}: {desc}{RESET}")
    reason = f.evidence.get("reason", "")
    if reason:
        print(f"    {color}   reason: {reason}{RESET}")


def print_ledger(session: QadarSession) -> None:
    """Print the ledger tail hash and chain verification."""
    ok = session.verify_chain()
    status = f"{GREEN}✓ intact{RESET}" if ok else f"{RED}✗ BROKEN{RESET}"
    print(f"\n  {CYAN}Ledger root: {session.tail_hash[:32]}…{RESET}")
    print(f"  {CYAN}Chain:      {status}{RESET}")
    print(f"  {CYAN}Findings:   {len(session.findings)}  Proofs: {len(session.proofs)}{RESET}")


# ── Replay / determinism verification ──────────────────────────────────


def run_stream(
    session: QadarSession,
    events: Sequence[ToolCallEvent],
    *,
    verbose: bool = True,
) -> list[Finding]:
    """Feed events into session, optionally printing each step."""
    all_findings: list[Finding] = []
    for event in events:
        findings = session.observe(event)
        all_findings.extend(findings)
        if verbose:
            print_event(event, findings)
    return all_findings


def _finding_signature(findings: list[Finding]) -> list[tuple]:
    """Extract a deterministic comparable signature from findings."""
    return [
        (
            f.tier.value,
            f.source_ref,
            f.sink_ref,
            f.data_class,
            f.contract_id,
            tuple(f.evidence.get("provenance_path") or ()),
        )
        for f in findings
    ]


def replay(
    events: Sequence[ToolCallEvent],
    original_findings: list[Finding],
    original_root: str,
    authorized_destinations: set[str] | None = None,
) -> bool:
    """Replay the same event stream on a FRESH session and verify determinism.

    Compares:
      - Finding signatures (tier, source, sink, data_class, path) — byte-identical.
      - Ledger tail hash — must match exactly.

    Returns True if replay is byte-identical, False otherwise.
    Prints a match/mismatch banner either way.
    """
    session2 = make_session(authorized_destinations=authorized_destinations)
    replayed = run_stream(session2, events, verbose=False)

    sig_a = _finding_signature(original_findings)
    sig_b = _finding_signature(replayed)
    root_b = session2.tail_hash

    findings_match = sig_a == sig_b
    root_match = original_root == root_b
    ok = findings_match and root_match

    print(f"\n  {BOLD}REPLAY VERIFICATION{RESET}")
    if findings_match:
        print(f"  {GREEN}✓ Findings: byte-identical ({len(original_findings)} finding(s)){RESET}")
    else:
        print(f"  {RED}✗ Findings MISMATCH{RESET}")
        print(f"    original: {sig_a}")
        print(f"    replay:   {sig_b}")
    if root_match:
        print(f"  {GREEN}✓ Ledger root: identical ({original_root[:24]}…){RESET}")
    else:
        print(f"  {RED}✗ Ledger root MISMATCH{RESET}")
        print(f"    original: {original_root}")
        print(f"    replay:   {root_b}")
    return ok


# ── Timing ──────────────────────────────────────────────────────────────


class Timer:
    """Context manager that prints elapsed time."""

    def __init__(self) -> None:
        self._start = 0.0

    def __enter__(self) -> Timer:
        self._start = time.perf_counter()
        return self

    def __exit__(self, *args: object) -> None:
        elapsed = time.perf_counter() - self._start
        print(f"\n  {DIM}⏱ completed in {elapsed:.3f}s{RESET}")


# ── Main entrypoint helper ──────────────────────────────────────────────


def demo_main(title: str, subtitle: str, fn: Any) -> None:
    """Standard demo entrypoint: banner, run, check exit code."""
    print_banner(title, subtitle)
    with Timer():
        ok = fn()
    if ok:
        print(f"\n  {GREEN}{BOLD}✓ DEMO PASSED{RESET}")
    else:
        print(f"\n  {RED}{BOLD}✗ DEMO FAILED{RESET}")
        sys.exit(1)

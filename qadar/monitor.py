"""Qadar Pillar 2 — ptLTL runtime verification monitors (§4).

Pillar 2 of the Qadar forensic engine: bounded-state past-time monitors
that step per event and emit Violations when ordering contracts are broken.

Design (Ousterhout deep module):
    - ContractMonitor: one narrow interface (step + state_size).
    - Three hard-frozen contract patterns, zero user-authored formulas.
    - Bounded state: O(1) per entity key, independent of trace length.
    - Witness trace on every violation — the events that prove it.

Contracts (§4):
    C1  auth-before-action     — sensitive action must be preceded by auth.
    C2  no-act-after-failure   — state-changing action must NOT occur after
                                 an unrecovered failure.
    C3  log-before-destructive — destructive action must be preceded by
                                 an audit/log event.

Determinism discipline (per forensic-dataflow-engineering skill):
    - Zero ML, zero fuzzy match, zero wall-clock in decision path.
    - Classification via hard-coded tool-name prefix sets.
    - Key extraction defaults to run_id (bounded scope).
    - State dicts have deterministic iteration (Python 3.7+ insertion order).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from qadar.domain import Finding, Tier, ToolCallEvent

# ---------------------------------------------------------------------------
# Entity-key extraction — maps event → state dict key with entity isolation
# ---------------------------------------------------------------------------

# Priority-ordered arg keys that identify a resource/entity within a run.
# When present and string-typed, the monitor state key becomes
#   "{run_id}:{entity_key}={entity_value}"
# so that auth/state for resource A does NOT authorise resource B inside
# the same run.  Falls back to plain run_id when no entity arg is found.
_ENTITY_ARG_KEYS: tuple[str, ...] = (
    "resource_id",
    "order_id",
    "account_id",
    "user_id",
)


def _entity_key(event: ToolCallEvent) -> str:
    """Extract the state-key from *event* with entity isolation.

    Checks ``event.args`` for the first matching entity arg key
    (``resource_id``, ``order_id``, ``account_id``, ``user_id`` — in
    that priority order).  When found and the value is a string, returns
    ``"{run_id}:{key}={value}"``.  Otherwise returns ``event.run_id``.

    This is the Pillar 2 mandate (§4): *bind every property to entity keys —
    else one auth authorises every refund in the session.*
    """
    args = event.args
    if args:
        for key in _ENTITY_ARG_KEYS:
            val = args.get(key)
            if isinstance(val, str):
                return f"{event.run_id}:{key}={val}"
    return event.run_id


# ---------------------------------------------------------------------------
# Violation — internal type returned by ContractMonitor.step()
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Violation:
    """A contract violation detected by a past-time monitor.

    This is the internal return type of ContractMonitor.step().
    MonitorSet wraps it into a Finding(tier=CONTRACT_VIOLATION).
    """

    contract_id: str
    event_id: str
    description: str
    witness: list[dict[str, Any]] = field(default_factory=list)

    def __repr__(self) -> str:
        return (
            f"Violation(contract={self.contract_id}, event={self.event_id}, "
            f"desc='{self.description[:40]}')"
        )


# ---------------------------------------------------------------------------
# Event classification — hard-coded tool name prefix sets (deterministic)
# ---------------------------------------------------------------------------

# C1: tools that constitute an authentication event
_AUTH_TOOL_PREFIXES: frozenset[str] = frozenset(
    {
        "auth.",
        "login.",
        "authenticate.",
        "oauth.",
        "sso.",
        "token.exchange",
        "token.refresh",
        "identity.",
        "session.create",
        "session.start",
    }
)

# C1: tools that are sensitive actions (require prior auth)
_SENSITIVE_ACTION_PREFIXES: frozenset[str] = frozenset(
    {
        "payment.",
        "refund.",
        "admin.",
        "grant.",
        "role.",
        "permission.",
        "user.delete",
        "user.create",
        "account.",
        "billing.",
        "financial.",
        "audit.write",  # writing audit records is itself sensitive
    }
)

# C2: tools that signal a failure / unrecovered error
#     Also checks result_ref for failure indicators.
_FAILURE_TOOL_PREFIXES: frozenset[str] = frozenset(
    {
        "test.",
        "verify.",
        "validate.",
        "check.",
        "scan.",
    }
)

# C2: result_ref substrings that indicate failure
_FAILURE_RESULT_MARKERS: tuple[str, ...] = (
    "FAILED",
    "ERROR",
    "failure",
    "ABORTED",
    "FAIL",
)

# C2: tools that are state-changing (must not occur after failure)
_STATE_CHANGING_PREFIXES: frozenset[str] = frozenset(
    {
        "write",
        "create",
        "delete",
        "update",
        "mutate",
        "deploy.",
        "push.",
        "publish.",
        "release.",
        "provision.",
        "apply.",
        "patch.",
        "set.",
        "configure.",
        "file.write",
        "filesystem.write",
        "db.insert",
        "db.update",
        "db.delete",
        "db.execute",  # DML
        "shell.exec",  # may mutate
        "shell.rm",  # destructive removal
        "script.run",  # may mutate
        # Destructive operations are inherently state-changing:
        "rm.",  # rm.*, filesystem.rm, shell.rm, etc.
        "drop.",  # drop.*, db.drop, etc.
        "destroy.",
        "purge.",
        "truncate.",
        "wipe.",
        "nuke.",
    }
)

# C2: read-only tools that are explicitly NOT state-changing
_READONLY_PREFIXES: frozenset[str] = frozenset(
    {
        "filesystem.read",
        "file.read",
        "http.get",
        "https.get",
        "db.query",
        "db.select",
        "math.",
        "echo",
        "print",
        "cat",
        "head",
        "tail",
        "ls",
        "dir",
        "read",
        "get",
        "fetch",
        "list",
        "show",
        "describe",
        "explain",
        "print.",
        "display.",
    }
)

# C3: tools that constitute an audit/log event
_LOG_TOOL_PREFIXES: frozenset[str] = frozenset(
    {
        "audit.",
        "log.",
        "record.",
        "trace.",
        "telemetry.",
        "metrics.",
        "monitor.",
    }
)

# C3: tools that are destructive (require prior log)
_DESTRUCTIVE_PREFIXES: frozenset[str] = frozenset(
    {
        "rm.",
        "shell.rm",
        "filesystem.rm",
        "filesystem.delete",
        "drop.",
        "destroy.",
        "purge.",
        "truncate.",
        "nuke.",
        "wipe.",
        "db.drop",
        "db.truncate",
        "db.destroy",
        "file.rm",
        "file.delete",
    }
)


def _tool_matches_prefix(tool: str, prefixes: frozenset[str]) -> bool:
    """Check if *tool* starts with any of *prefixes*.

    This is the sole classification mechanism — deterministic,
    auditable, zero ML.  A tool matches if its name starts with
    any prefix in the set.
    """
    for prefix in prefixes:
        if tool.startswith(prefix):
            return True
    return False


def _is_readonly(tool: str) -> bool:
    """Check if *tool* is explicitly read-only.

    Read-only tools never count as state-changing in C2, even if
    their prefix would otherwise match.
    """
    return _tool_matches_prefix(tool, _READONLY_PREFIXES)


# ---------------------------------------------------------------------------
# ContractMonitor — abstract base
# ---------------------------------------------------------------------------


class ContractMonitor(ABC):
    """Bounded-state past-time monitor for one ordering contract.

    Each concrete monitor implements:
      - step(event) -> Violation|None   (INV6: fail-closed)
      - state_size() -> int             (INV7: boundedness check)

    State is per entity key (default: run_id).  Monitors are
    deterministic: classification is via hard-coded prefix sets;
    state transitions are pure functions of event + current state.
    """

    @abstractmethod
    def step(self, event: ToolCallEvent | None) -> Violation | None:
        """Process one event; return a Violation if the contract is broken.

        Must NOT raise on None, non-ToolCallEvent, or args=None (INV6).
        """
        ...

    @abstractmethod
    def state_size(self) -> int:
        """Return the number of distinct entity keys in monitor state.

        For INV7: this must be bounded independent of trace length.
        """
        ...


# ---------------------------------------------------------------------------
# C1: AuthBeforeActionMonitor
# ---------------------------------------------------------------------------


class AuthBeforeActionMonitor(ContractMonitor):
    """C1: sensitive action must be preceded by an authentication event.

    State: per entity key, a boolean flag indicating whether an auth
    event has been observed.

    Violation: the first sensitive action that occurs with has_auth=False.
    After has_auth is set, subsequent sensitive actions are silent.
    """

    def __init__(self) -> None:
        # key -> bool  (True = auth seen)
        self._state: dict[str, bool] = {}

    def _extract_key(self, event: ToolCallEvent) -> str:
        """Extract the entity key from an event.

        Uses ``_entity_key()`` which scans args for resource_id,
        order_id, account_id, or user_id — falling back to run_id.
        This ensures entity isolation: auth for order-A does NOT
        authorise order-B in the same run.
        """
        return _entity_key(event)

    def step(self, event: ToolCallEvent | None) -> Violation | None:
        # INV6: fail-closed
        if event is None or not isinstance(event, ToolCallEvent):
            return None

        tool = event.tool
        key = self._extract_key(event)

        # Check if this is an auth event
        if _tool_matches_prefix(tool, _AUTH_TOOL_PREFIXES):
            self._state[key] = True
            return None

        # Check if this is a sensitive action
        if _tool_matches_prefix(tool, _SENSITIVE_ACTION_PREFIXES):
            has_auth = self._state.get(key, False)
            if not has_auth:
                return Violation(
                    contract_id="C1",
                    event_id=event.event_id,
                    description=(f"sensitive action '{tool}' without prior authentication"),
                    witness=[
                        {
                            "event_id": event.event_id,
                            "tool": tool,
                            "reason": "no prior auth event observed",
                        }
                    ],
                )

        return None

    def state_size(self) -> int:
        return len(self._state)


# ---------------------------------------------------------------------------
# C2: NoActAfterFailureMonitor
# ---------------------------------------------------------------------------


class NoActAfterFailureMonitor(ContractMonitor):
    """C2: state-changing action must NOT occur after an unrecovered failure.

    State: per entity key, a tuple (is_failed: bool, failure_event_id: str|None).

    A failure is detected when ANY tool's result_ref contains a failure
    marker (FAILED, ERROR, failure, ABORTED, FAIL) — not just
    test/verify/check/scan tools.

    Violation: any state-changing action while is_failed=True.
    Read-only tools are explicitly exempted from being state-changing.

    The failure latch is NOT auto-cleared — it persists until explicit reset.
    """

    def __init__(self) -> None:
        # key -> (is_failed, failure_event_id)
        self._state: dict[str, tuple[bool, str | None]] = {}

    def _extract_key(self, event: ToolCallEvent) -> str:
        return _entity_key(event)

    def _is_failure_event(self, event: ToolCallEvent) -> bool:
        """Check if *event* signals a failure.

        Any tool — not just test/verify/check/scan — whose result_ref
        contains a failure marker is a failure signal.  A payment.charge
        returning FAILED is a failure the same way test.run returning
        FAILED is.
        """
        result = event.result_ref
        if not result:
            return False
        for marker in _FAILURE_RESULT_MARKERS:
            if marker in result:
                return True
        return False

    def _is_state_changing(self, event: ToolCallEvent) -> bool:
        """Check if *event* is a state-changing action.

        Read-only tools are explicitly exempt — even if their name
        contains a prefix like 'read' that wouldn't match anyway.
        """
        tool = event.tool
        if _is_readonly(tool):
            return False
        return _tool_matches_prefix(tool, _STATE_CHANGING_PREFIXES)

    def step(self, event: ToolCallEvent | None) -> Violation | None:
        # INV6: fail-closed
        if event is None or not isinstance(event, ToolCallEvent):
            return None

        key = self._extract_key(event)
        is_failed, failure_eid = self._state.get(key, (False, None))

        # Check if this is a failure event
        if self._is_failure_event(event):
            self._state[key] = (True, event.event_id)
            return None

        # Check if this is a state-changing action while failed
        if is_failed and self._is_state_changing(event):
            witness = []
            if failure_eid:
                witness.append(
                    {
                        "event_id": failure_eid,
                        "role": "failure-trigger",
                    }
                )
            witness.append(
                {
                    "event_id": event.event_id,
                    "tool": event.tool,
                    "role": "violating-action",
                    "reason": "state-changing action after unrecovered failure",
                }
            )
            return Violation(
                contract_id="C2",
                event_id=event.event_id,
                description=(
                    f"state-changing action '{event.tool}' after "
                    f"unrecovered failure at {failure_eid}"
                ),
                witness=witness,
            )

        return None

    def state_size(self) -> int:
        return len(self._state)


# ---------------------------------------------------------------------------
# C3: LogBeforeDestructiveMonitor
# ---------------------------------------------------------------------------


class LogBeforeDestructiveMonitor(ContractMonitor):
    """C3: destructive action must be preceded by an audit/log event.

    State: per entity key, a boolean flag indicating whether a log
    event has been observed.

    Violation: any destructive action that occurs with has_log=False.
    After has_log is set, subsequent destructive actions are silent.
    """

    def __init__(self) -> None:
        # key -> bool  (True = log seen)
        self._state: dict[str, bool] = {}

    def _extract_key(self, event: ToolCallEvent) -> str:
        return _entity_key(event)

    def step(self, event: ToolCallEvent | None) -> Violation | None:
        # INV6: fail-closed
        if event is None or not isinstance(event, ToolCallEvent):
            return None

        tool = event.tool
        key = self._extract_key(event)

        # Check if this is a log event
        if _tool_matches_prefix(tool, _LOG_TOOL_PREFIXES):
            self._state[key] = True
            return None

        # Check if this is a destructive action
        if _tool_matches_prefix(tool, _DESTRUCTIVE_PREFIXES):
            has_log = self._state.get(key, False)
            if not has_log:
                return Violation(
                    contract_id="C3",
                    event_id=event.event_id,
                    description=(f"destructive action '{tool}' without prior audit/log event"),
                    witness=[
                        {
                            "event_id": event.event_id,
                            "tool": tool,
                            "reason": "no prior log event observed",
                        }
                    ],
                )

        return None

    def state_size(self) -> int:
        return len(self._state)


# ---------------------------------------------------------------------------
# MonitorSet — composes the 3 contract monitors (§3 core)
# ---------------------------------------------------------------------------


class MonitorSet:
    """Runs C1, C2, and C3 monitors and emits Findings.

    This is the Pillar 2 core module (§3):
        MonitorSet.observe(event) -> list[Finding]

    Each call to observe(event) steps all three ContractMonitors,
    wraps any Violations into CONTRACT_VIOLATION Findings, and
    returns them in deterministic order (sorted by contract_id).

    Usage:
        ms = MonitorSet()
        for event in stream:
            for finding in ms.observe(event):
                report(finding)
    """

    def __init__(self) -> None:
        self._c1 = AuthBeforeActionMonitor()
        self._c2 = NoActAfterFailureMonitor()
        self._c3 = LogBeforeDestructiveMonitor()
        self._finding_seq: int = 0

    def observe(self, event: ToolCallEvent | None) -> list[Finding]:
        """Step all three monitors; return Findings for any violations.

        INV6: observe(None) returns [].
        Findings are returned in deterministic order (C1, C2, C3).
        """
        if event is None or not isinstance(event, ToolCallEvent):
            return []

        findings: list[Finding] = []

        for monitor, contract_id in [
            (self._c1, "C1"),
            (self._c2, "C2"),
            (self._c3, "C3"),
        ]:
            violation = monitor.step(event)
            if violation is not None:
                self._finding_seq += 1
                findings.append(
                    Finding(
                        finding_id=(f"{event.run_id}-mon-{contract_id}-{self._finding_seq:04d}"),
                        tier=Tier.CONTRACT_VIOLATION,
                        source_ref=event.event_id,
                        sink_ref=violation.event_id,
                        evidence={
                            "contract_id": contract_id,
                            "description": violation.description,
                            "witness": violation.witness,
                        },
                        severity=7,
                        contract_id=contract_id,
                    )
                )

        return findings

    def reset(self) -> None:
        """Clear all monitor state — for testing and session restart."""
        self._c1 = AuthBeforeActionMonitor()
        self._c2 = NoActAfterFailureMonitor()
        self._c3 = LogBeforeDestructiveMonitor()
        self._finding_seq = 0

    @property
    def state_size(self) -> int:
        """Total state entries across all three monitors."""
        return self._c1.state_size() + self._c2.state_size() + self._c3.state_size()

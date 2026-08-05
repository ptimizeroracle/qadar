"""Append-only, hash-chained decision ledger.

Storage format: JSONL (one JSON object per line).

Why JSONL (not SQLite) for v1:
  1. Human-readable — operators can ``tail -f``, ``grep``, ``jq`` the ledger.
  2. Append-only by nature — truncating or inserting mid-file is awkward,
     which complements tamper-evident chaining.
  3. No dependency beyond the Python standard library.
  4. The v1 sidecar is single-process; there are no concurrent writers.
     If multi-process writes become necessary, a migration to SQLite WAL
     mode would be straightforward (append a record to a ``decisions``
     table, index on ``hash``).

Chain construction
------------------
::

    GENESIS = SHA-256("TOOLGUARD-GENESIS")

    record_0:
      prev_hash  = GENESIS
      content    = CANONICAL_JSON(decision_fields)
      hash       = SHA-256(prev_hash || SHA-256(content))

    record_N (N > 0):
      prev_hash  = record_{N-1}.hash
      content    = CANONICAL_JSON(decision_fields)
      hash       = SHA-256(prev_hash || SHA-256(content))

Because ``hash`` incorporates ``prev_hash``, mutating any past record
invalidates every subsequent hash — the entire suffix of the chain fails
verification.  This is the standard Merkle-Damgård construction applied
to a linear log.

Tamper detection — and its boundary
-----------------------------------
``verify_chain()`` re-reads the entire file, recomputes every ``hash``,
and compares against the stored value.  An empty ledger (no records) is
vacuously intact.

**What this detects:** any *partial* mutation.  Editing, deleting,
inserting, reordering, or rewriting the hash field of a record without
recomputing every following record breaks the link and fails
verification.  This covers the accidental-corruption and
careless-tampering cases.

**What this does NOT detect:** a *consistent whole-file rewrite*.  The
chain is anchored at :data:`GENESIS`, a public constant — not at a
secret or an externally witnessed value.  An adversary with write access
to the ledger file can drop or alter records, recompute the whole chain
from ``GENESIS``, and ``verify_chain()`` will return ``True``.  There is
no signature and no external anchor, so nothing binds this file to the
history that actually happened.

Closing that gap requires binding the head hash to something the
adversary does not control — an HMAC or signature over each record, or
periodically publishing the head hash to an append-only external
witness.  Tracked in issue #15.  Until then, treat the ledger as
tamper-evident *against partial edits*, and rely on filesystem
permissions and off-box log shipping for the rest.

See ``tests/test_ledger.py::test_whole_file_rewrite_is_not_detected``,
which pins this boundary so it cannot regress silently.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any

from toolguard._decision import Decision

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

GENESIS: str = hashlib.sha256(b"TOOLGUARD-GENESIS").hexdigest()
"""Chain root — the ``prev_hash`` of the first record.

Every ledger starts from this fixed seed so that two ledgers
recording identical decisions produce identical chain hashes,
making verification deterministic across replicas.  The seed
string is baked into the source, not configurable, because a
mutable root would allow an attacker to restart the chain and
hide prior records.
"""

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


class Ledger:
    """Append-only, hash-chained decision ledger.

    Usage::

        ledger = Ledger("/var/log/toolguard/decisions.ldg")
        decision = ledger.append(decision, tool_call)
        assert ledger.verify_chain()

    The ledger file is created on the first ``append()``, not at
    construction time — an instance that is never written to leaves
    no empty file on disk.
    """

    def __init__(self, path: str) -> None:
        """Open (or prepare) a ledger at *path*.

        Parameters
        ----------
        path:
            Filesystem path to the JSONL ledger file.  The file is
            created on the first ``append()``; until then the ledger
            behaves as empty.  If the file already exists, the
            instance reads the chain tail so subsequent appends
            continue the existing chain.
        """
        self._path = path
        self._prev_hash = GENESIS
        self._count = 0

        # If the file exists, scan to the end to recover chain state
        if os.path.exists(self._path):
            self._recover_state()

    # ------------------------------------------------------------------
    # Core operations
    # ------------------------------------------------------------------

    def append(self, decision: Decision, tool_call: dict[str, Any]) -> Decision:
        """Append a decision to the ledger and return it with chain ids set.

        The returned ``Decision`` is the same object with ``decision_id``
        set to the chain hash and ``prev_decision_id`` set to the previous
        record's hash (or ``GENESIS`` for the first record).  Because
        ``Decision`` is frozen, the fields are set via ``object.__setattr__``.

        Parameters
        ----------
        decision:
            The policy decision to record.  Must have ``action``,
            ``risk_class``, ``reason``, ``tool_name``, and
            ``normalized_args`` populated.  The ``decision_id`` and
            ``prev_decision_id`` fields are ignored — the ledger
            computes and sets both.
        tool_call:
            The raw tool-call dict (preserved in the ledger record for
            full audit context; ``tool_name`` and ``normalized_args``
            on the Decision are the primary integrity fields).

        Returns
        -------
        Decision
            The same frozen object with ``decision_id`` and
            ``prev_decision_id`` now set.
        """
        # Build the content payload for hashing — these are the fields
        # whose integrity the hash chain protects.
        content = _canonical_decision_json(decision)
        content_hash = hashlib.sha256(content).hexdigest()
        chain_hash = _compute_chain_hash(self._prev_hash, content_hash)

        # Set the chain ids on the frozen Decision
        object.__setattr__(decision, "prev_decision_id", self._prev_hash)
        object.__setattr__(decision, "decision_id", chain_hash)

        # Serialize the record
        record: dict[str, Any] = {
            "prev_hash": self._prev_hash,
            "hash": chain_hash,
            "decision": {
                "action": decision.action.value,
                "risk_class": decision.risk_class.value,
                "reason": decision.reason,
                "tool_name": decision.tool_name,
                "normalized_args": decision.normalized_args,
                "decision_id": chain_hash,
                "prev_decision_id": self._prev_hash,
            },
            "tool_call": tool_call,
            "ts": time.time(),
        }

        # Append to file — create if first write
        with open(self._path, "a") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")

        # Advance chain state
        self._prev_hash = chain_hash
        self._count += 1

        return decision

    def verify_chain(self) -> bool:
        """Verify that the chain links are internally consistent.

        Re-reads the entire file, recomputes every chain hash, and
        compares against the stored value.  Returns ``True`` only if
        every record's hash matches and every ``prev_hash`` links to
        the correct predecessor.

        An empty ledger (file does not exist or contains no records)
        is vacuously intact — there is nothing to tamper with.

        .. warning::
           ``True`` means *this file is internally consistent*, not
           *this file is the history that happened*.  The chain is
           anchored at the public :data:`GENESIS` constant, so an
           adversary who can write the file may drop or alter records
           and recompute the chain from scratch; that forgery verifies
           as intact.  Detecting it requires a signature or an external
           anchor — see the module docstring and issue #15.

        Returns
        -------
        bool
            ``True`` if the chain is internally consistent, ``False`` if
            a partial mutation is detected.
        """
        if not os.path.exists(self._path):
            return True

        expected_prev = GENESIS

        try:
            with open(self._path) as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    record = json.loads(line)

                    # Verify prev_hash links correctly
                    if record.get("prev_hash") != expected_prev:
                        return False

                    # Reconstruct the decision from stored fields
                    decision_part = record.get("decision", {})
                    content = _canonical_fields_json(decision_part)
                    content_hash = hashlib.sha256(content).hexdigest()
                    expected_hash = _compute_chain_hash(expected_prev, content_hash)

                    # Verify the chain hash
                    if record.get("hash") != expected_hash:
                        return False

                    # Advance
                    expected_prev = record["hash"]

        except (json.JSONDecodeError, KeyError, ValueError):
            return False

        return True

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------

    def __len__(self) -> int:
        """Return the number of records appended in this session.

        Note that this is the in-memory count for the current ``Ledger``
        instance, not a re-read of the file.  Records appended by other
        instances are not visible until the file is re-read
        (e.g. via ``verify_chain()`` which does not update ``_count``).
        """
        return self._count

    def _recover_state(self) -> None:
        """Scan the existing ledger file to recover chain tail and count.

        Called on ``__init__`` when the file already exists so that
        appends to a reopened ledger continue the existing hash chain
        instead of starting a new one from GENESIS.
        """
        last_hash = GENESIS
        count = 0
        with open(self._path) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                last_hash = record.get("hash", GENESIS)
                count += 1
        self._prev_hash = last_hash
        self._count = count


# ---------------------------------------------------------------------------
# Internal — hash computation
# ---------------------------------------------------------------------------


def _compute_chain_hash(prev_hash: str, content_hash: str) -> str:
    """Compute the chain hash: SHA-256(prev_hash + content_hash)."""
    payload = (prev_hash + content_hash).encode()
    return hashlib.sha256(payload).hexdigest()


def _canonical_decision_json(decision: Decision) -> bytes:
    """Serialize a Decision's integrity fields into canonical JSON bytes.

    The ordering is fixed and ``sort_keys=True`` ensures deterministic
    output regardless of Python dict insertion order.
    """
    payload = {
        "action": decision.action.value,
        "risk_class": decision.risk_class.value,
        "reason": decision.reason,
        "tool_name": decision.tool_name,
        "normalized_args": decision.normalized_args,
    }
    return json.dumps(payload, sort_keys=True).encode()


def _canonical_fields_json(decision_part: dict[str, Any]) -> bytes:
    """Serialize decision fields from a stored record into canonical JSON.

    Only the five integrity fields (action, risk_class, reason,
    tool_name, normalized_args) are used — stored ids are excluded
    because they are derived from these fields.
    """
    payload = {
        "action": decision_part.get("action", ""),
        "risk_class": decision_part.get("risk_class", ""),
        "reason": decision_part.get("reason", ""),
        "tool_name": decision_part.get("tool_name", ""),
        "normalized_args": decision_part.get("normalized_args", {}),
    }
    return json.dumps(payload, sort_keys=True).encode()

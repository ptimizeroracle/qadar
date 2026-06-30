"""Shared type definitions for ToolGuard.

These are internal to the package; the public API re-exports only
the types that callers need to interpret a Decision.
"""

from enum import Enum


class RiskClass(Enum):
    """Risk taxonomy — exactly five classes, ordered by severity.

    Classification rules:
        - READ_ONLY:           No side effects, no data access beyond the call itself.
        - REVERSIBLE_WRITE:    Writes that can be undone (create, update with rollback).
        - DESTRUCTIVE:         Irreversible operations (DELETE, DROP, force-push, rm -rf).
        - CREDENTIAL_TOUCHING: Reads or modifies secrets, tokens, env vars with credentials.
        - EXFILTRATION:        Sends data outside the trust boundary (HTTP POST to external,
                               email, upload to remote).
    """

    READ_ONLY = "read-only"
    REVERSIBLE_WRITE = "reversible-write"
    DESTRUCTIVE = "destructive"
    CREDENTIAL_TOUCHING = "credential-touching"
    EXFILTRATION = "exfiltration"

"""CliApproval — file-based local control-channel approval.

For self-host / dev environments where a webhook endpoint is not practical.
The broker writes a request file and polls for a response file in a shared
directory.  An operator (or automation) writes "approve" or "deny" into the
response file, and the broker resolves the outcome.

FAIL-CLOSED by construction: timeout, I/O errors, and ambiguous response
content all return DENIED.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import stat
import tempfile
from pathlib import Path

from toolguard._decision import Decision
from toolguard.normalize import NormalizedCall
from toolguard.protocols import ApprovalOutcome

logger = logging.getLogger(__name__)

# Owner-only permissions for the control channel (rwx------).
_CHANNEL_DIR_MODE = 0o700


class ChannelDirInsecureError(RuntimeError):
    """The approval control-channel directory is not safe to use.

    Raised instead of silently continuing: this directory carries the
    ``.response`` files that decide whether a REQUIRE_APPROVAL tool-call
    proceeds.  A directory another local user can write to is a forgeable
    approval channel — refusing to start is the fail-closed behaviour.
    """


def _default_channel_dir() -> Path:
    """Per-user control-channel path.

    Prefers ``$XDG_RUNTIME_DIR`` (already owner-only on systemd hosts) and
    falls back to a uid-scoped directory under the system temp dir.  The uid
    suffix keeps two users on the same host from colliding on one path, which
    the old shared ``/tmp/toolguard-approvals`` default did not.
    """
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
    if runtime_dir:
        return Path(runtime_dir) / "toolguard-approvals"
    uid = getattr(os, "getuid", lambda: "nouid")()
    return Path(tempfile.gettempdir()) / f"toolguard-approvals-{uid}"


class CliApproval:
    """Approval broker that resolves via a shared file-system control channel.

    Protocol
    --------
    1. Broker writes ``{channel_dir}/{decision_id}.request`` with a JSON
       payload describing the decision and normalised tool-call.
    2. Broker polls for ``{channel_dir}/{decision_id}.response`` every
       ``poll_interval_s`` seconds.
    3. When the response file appears, the broker reads its content,
       strips whitespace, lowercases it, and:
       - ``"approve"`` → ``APPROVED``
       - ``"deny"``   → ``DENIED``
       - anything else → ``DENIED`` (fail-closed)
    4. Both files are deleted on resolution (success or failure).

    This is a *deep module*: the single ``request()`` method hides the
    file-system protocol, polling loop, timeout, cleanup, and fail-closed
    semantics behind a stable ``ApprovalBroker`` interface.

    Parameters
    ----------
    channel_dir:
        Directory for request/response files.  Created 0o700 if it doesn't
        exist.  Defaults to a per-user path (``$XDG_RUNTIME_DIR`` when set,
        otherwise a uid-scoped directory in the system temp dir).  Raises
        :class:`ChannelDirInsecureError` if the directory is owned by another
        user or is readable/writable by group or other — such a channel would
        let a local attacker forge approvals.
    timeout_s:
        Maximum time in seconds to wait for a response file.  Default 30s.
    poll_interval_s:
        Seconds between response-file checks.  Default 1.0s.
    """

    def __init__(
        self,
        channel_dir: str | None = None,
        timeout_s: float = 30.0,
        poll_interval_s: float = 1.0,
    ) -> None:
        self._channel_dir: Path = (
            Path(channel_dir) if channel_dir is not None else _default_channel_dir()
        )
        self._timeout_s: float = timeout_s
        self._poll_interval_s: float = poll_interval_s

        # Create the channel directory eagerly so the first request()
        # call doesn't fail on a missing directory.
        self._channel_dir.mkdir(parents=True, exist_ok=True, mode=_CHANNEL_DIR_MODE)
        self._assert_channel_dir_secure()

    def _assert_channel_dir_secure(self) -> None:
        """Refuse a control-channel directory another local user can write to.

        ``mkdir(exist_ok=True)`` silently accepts a pre-existing directory, and
        ``mode`` is ignored when the directory already exists.  Since an
        attacker who controls this directory can drop a ``<decision_id>.response``
        file containing ``approve`` and forge a human approval, a pre-created
        or group/world-writable directory must be rejected rather than used.
        """
        info = self._channel_dir.stat()

        current_uid = getattr(os, "getuid", lambda: None)()
        if current_uid is not None and info.st_uid != current_uid:
            raise ChannelDirInsecureError(
                f"Approval channel {self._channel_dir} is owned by uid "
                f"{info.st_uid}, not {current_uid}. Refusing to use a control "
                "channel owned by another user — approvals would be forgeable."
            )

        if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            # Tighten in place when we own it; only give up if that fails.
            try:
                self._channel_dir.chmod(_CHANNEL_DIR_MODE)
            except OSError as exc:
                raise ChannelDirInsecureError(
                    f"Approval channel {self._channel_dir} is accessible to other "
                    f"users (mode {info.st_mode & 0o777:o}) and could not be "
                    f"restricted: {exc}"
                ) from exc

    async def request(
        self,
        decision: Decision,
        call: NormalizedCall,
    ) -> ApprovalOutcome:
        """Write a request file and poll for the operator's response.

        Fail-closed guarantee: returns DENIED if the response file does not
        appear within ``timeout_s``, cannot be read, or contains anything
        other than ``"approve"`` or ``"deny"`` (case-insensitive,
        whitespace-trimmed).

        Parameters
        ----------
        decision:
            The REQUIRE_APPROVAL decision from the policy engine.
        call:
            The normalised tool-call being evaluated.

        Returns
        -------
        ApprovalOutcome
            APPROVED if the response file contains ``"approve"``.
            DENIED in all other cases (timeout, error, garbage, explicit deny).
        """
        decision_id = decision.compute_id()
        request_path = self._channel_dir / f"{decision_id}.request"
        response_path = self._channel_dir / f"{decision_id}.response"

        # Phase 1 — write the request file so the operator can inspect it.
        try:
            payload = {
                "decision_id": decision_id,
                "action": decision.action.value,
                "risk_class": decision.risk_class.value,
                "reason": decision.reason,
                "tool_name": decision.tool_name,
                "normalized_args": decision.normalized_args,
                "command": call.command,
            }
            request_path.write_text(json.dumps(payload, indent=2))
        except OSError as exc:
            logger.warning(
                "CliApproval: cannot write request file %s (%s) — denying (fail-closed)",
                request_path,
                exc,
            )
            return ApprovalOutcome.DENIED

        # Phase 2 — poll for the response file.
        try:
            outcome = await self._poll(response_path)
        finally:
            # Phase 3 — clean up both files (best-effort).
            self._cleanup(request_path, response_path)

        return outcome

    async def _poll(self, response_path: Path) -> ApprovalOutcome:
        """Poll for *response_path* until it appears or timeout expires."""
        deadline = asyncio.get_event_loop().time() + self._timeout_s

        while True:
            remaining = deadline - asyncio.get_event_loop().time()
            if remaining <= 0:
                logger.warning(
                    "CliApproval: timeout after %.1fs waiting for %s — denying (fail-closed)",
                    self._timeout_s,
                    response_path,
                )
                return ApprovalOutcome.DENIED

            if response_path.exists():
                return self._read_response(response_path)

            # Sleep for the poll interval, but not past the deadline.
            sleep_time = min(self._poll_interval_s, remaining)
            await asyncio.sleep(sleep_time)

    def _read_response(self, path: Path) -> ApprovalOutcome:
        """Read and parse *path*.  Any error → DENIED (fail-closed)."""
        try:
            raw = path.read_text()
        except OSError as exc:
            logger.warning(
                "CliApproval: cannot read response file %s (%s) — denying (fail-closed)",
                path,
                exc,
            )
            return ApprovalOutcome.DENIED

        value = raw.strip().lower()
        if value == "approve":
            return ApprovalOutcome.APPROVED
        elif value == "deny":
            return ApprovalOutcome.DENIED
        else:
            logger.warning(
                "CliApproval: unrecognised response value %r in %s — "
                "denying (fail-closed).  Expected 'approve' or 'deny'.",
                raw,
                path,
            )
            return ApprovalOutcome.DENIED

    @staticmethod
    def _cleanup(request_path: Path, response_path: Path) -> None:
        """Delete both files; silence any errors (best-effort cleanup)."""
        for p in (request_path, response_path):
            with contextlib.suppress(OSError):
                p.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Protocol conformance check — runs at import time
# ---------------------------------------------------------------------------


def _check_protocol() -> None:
    from toolguard.protocols import ApprovalBroker

    if not isinstance(CliApproval(), ApprovalBroker):
        raise TypeError(
            "CliApproval does not satisfy ApprovalBroker protocol — "
            "the request() signature may have drifted."
        )


_check_protocol()
del _check_protocol

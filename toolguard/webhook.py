"""WebhookApproval — human-in-the-loop approval via HTTP webhook.

Posts REQUIRE_APPROVAL decisions to an external approver endpoint and
resolves them to APPROVED or DENIED.  The broker is FAIL-CLOSED by
construction: any error path (timeout, connection refused, non-200 status,
malformed response, ambiguous decision value) returns DENIED.

Uses aiohttp for async HTTP.  No retry — the approver is expected to be a
reliable, low-latency service.  Retry semantics (if needed) belong in a
reverse proxy, not in the governance sidecar.
"""

from __future__ import annotations

import asyncio
import logging

import aiohttp

from toolguard._decision import Decision
from toolguard.normalize import NormalizedCall
from toolguard.protocols import ApprovalOutcome

logger = logging.getLogger(__name__)


class WebhookApproval:
    """Approval broker that POSTs decisions to an HTTP endpoint.

    The webhook receives a JSON payload describing the decision and the
    normalised tool-call.  It MUST respond with ``{"decision": "approve"}``
    or ``{"decision": "deny"}`` within ``timeout_s`` seconds.  Any other
    response — including non-200 status codes, missing/malformed JSON,
    or unrecognised decision values — is treated as DENY (fail-closed).

    This is a *deep module*: the single ``request()`` method hides all
    HTTP concerns (session management, timeout, error handling, JSON
    parsing) behind a stable ``ApprovalBroker`` interface.

    Parameters
    ----------
    url:
        The webhook endpoint URL.  Must be an HTTP or HTTPS URL.
    timeout_s:
        Maximum time in seconds to wait for a response.  Default 30s.
    """

    def __init__(self, url: str, timeout_s: float = 30.0) -> None:
        self._url: str = url
        self._timeout_s: float = timeout_s

    async def request(
        self,
        decision: Decision,
        call: NormalizedCall,
    ) -> ApprovalOutcome:
        """POST the decision to the webhook and resolve the outcome.

        Fail-closed guarantee: returns DENIED for any error condition,
        including timeout, connection failure, non-200 response, or
        unrecognised/ambiguous JSON body.

        Parameters
        ----------
        decision:
            The REQUIRE_APPROVAL decision from the policy engine.
        call:
            The normalised tool-call being evaluated.

        Returns
        -------
        ApprovalOutcome
            APPROVED if the webhook returned ``{"decision": "approve"}``
            with status 200.  DENIED in all other cases.
        """
        payload = {
            "decision_id": decision.decision_id,
            "action": decision.action.value,
            "risk_class": decision.risk_class.value,
            "reason": decision.reason,
            "tool_name": decision.tool_name,
            "normalized_args": decision.normalized_args,
            "command": call.command,
        }

        try:
            timeout = aiohttp.ClientTimeout(total=self._timeout_s)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.post(self._url, json=payload) as resp:
                    # Only 200 is considered a valid approval response.
                    if resp.status != 200:
                        logger.warning(
                            "WebhookApproval: %s returned HTTP %d — denying "
                            "(fail-closed)",
                            self._url,
                            resp.status,
                        )
                        return ApprovalOutcome.DENIED

                    # Parse the response body.  Any parse failure is DENY.
                    data = await resp.json()

                # Read the decision field.  Only exact matches are valid.
                raw = data.get("decision")
                if raw is None:
                    logger.warning(
                        "WebhookApproval: %s response missing 'decision' field "
                        "— denying (fail-closed).  Body keys: %s",
                        self._url,
                        list(data.keys()) if isinstance(data, dict) else type(data).__name__,
                    )
                    return ApprovalOutcome.DENIED

                value = str(raw).strip().lower()
                if value == "approve":
                    return ApprovalOutcome.APPROVED
                elif value == "deny":
                    return ApprovalOutcome.DENIED
                else:
                    logger.warning(
                        "WebhookApproval: %s returned unrecognised decision "
                        "value %r — denying (fail-closed).  Expected 'approve' "
                        "or 'deny'.",
                        self._url,
                        raw,
                    )
                    return ApprovalOutcome.DENIED

        except asyncio.TimeoutError:
            logger.warning(
                "WebhookApproval: %s timed out after %.1fs — denying "
                "(fail-closed)",
                self._url,
                self._timeout_s,
            )
            return ApprovalOutcome.DENIED

        except aiohttp.ClientError as exc:
            logger.warning(
                "WebhookApproval: %s connection failed (%s: %s) — denying "
                "(fail-closed)",
                self._url,
                type(exc).__name__,
                exc,
            )
            return ApprovalOutcome.DENIED

        except Exception:
            logger.exception(
                "WebhookApproval: %s unexpected error — denying (fail-closed)",
                self._url,
            )
            return ApprovalOutcome.DENIED


# ---------------------------------------------------------------------------
# Protocol conformance check — runs at import time
# ---------------------------------------------------------------------------


def _check_protocol() -> None:
    from toolguard.protocols import ApprovalBroker

    if not isinstance(WebhookApproval("http://localhost:1"), ApprovalBroker):
        raise TypeError(
            "WebhookApproval does not satisfy ApprovalBroker protocol — "
            "the request() signature may have drifted."
        )


_check_protocol()
del _check_protocol

"""Self-hostable remote WebAuthn approval micro-UI service for Qadar PCAA (issue #43).

:class:`RemoteApprovalServer` is a standard-library ``ThreadingHTTPServer``
that holds many human approval requests at once:

1. An agent backend creates a request with ``POST /api/requests`` and a bearer
   token. The server builds the canonical PCAA ``AttestationPayload``, binds
   the action parameters through ``action_hash`` and derives the WebAuthn
   challenge from the payload.
2. A human opens the capability URL ``GET /approve/<request_id>``, reviews the
   escaped action parameters and approves with a passkey
   (``navigator.credentials.get``) or rejects the request.
3. ``POST /api/requests/<request_id>/approve`` verifies the P-256 assertion
   with :func:`qadar.webauthn.verify_webauthn` against a pinned approver key
   and the server :class:`~qadar.webauthn.WebAuthnPolicy` before it stores a
   ``{"attestations": [envelope]}`` proof bundle.
4. The backend polls ``GET /api/requests/<request_id>`` or receives a callback
   webhook and hands the proof bundle to :class:`qadar.pca.ActionGuard`.

All request state lives in memory behind one lock, and each request leaves
``pending`` at most once.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import html
import ipaddress
import json
import re
import secrets
import socket
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, cast
from urllib.parse import urlsplit

from qadar.pca import ProofBundle, compute_action_hash
from qadar.sinks import _default_http_transport
from qadar.webauthn import (
    WebAuthnPolicy,
    _no_duplicate_keys_hook,
    _parse_nonempty_hex,
    build_approval_payload,
    compute_webauthn_challenge,
    verify_webauthn,
)

__all__ = [
    "ApprovalRequest",
    "CallbackTransport",
    "RemoteApprovalError",
    "RemoteApprovalServer",
]

CallbackTransport = Callable[[str, bytes, dict[str, str], float], int]

_MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB fail-closed cap
_MAX_TEXT_FIELD_CHARS = 4096
_MAX_REASON_CHARS = 2000
_MAX_KID_CHARS = 256
_MAX_SEQ = 9_007_199_254_740_991  # largest integer every JSON parser keeps exactly
_FINISHED_RETENTION_SECS = 86_400
_HANDLER_TIMEOUT_SECS = 30.0
_DEFAULT_CALLBACK_TIMEOUT_SECS = 5.0

_REQUEST_STATUSES = frozenset({"pending", "approved", "rejected", "expired"})
_REQUEST_FIELDS = frozenset(
    {
        "issuer",
        "predicate",
        "entity_key",
        "tool",
        "state_hash",
        "action_params",
        "action_hash",
        "aud",
        "run_id",
        "seq",
        "ttl_secs",
        "summary",
        "callback_url",
    }
)
_ASSERTION_FIELDS = frozenset({"kid", "authenticatorDataHex", "clientDataJSON", "signatureHex"})
_REJECT_FIELDS = frozenset({"reason"})

_REQUEST_ID_PATTERN = r"[A-Za-z0-9_-]{16,128}"
_API_REQUEST_PATH_RE = re.compile(rf"/api/requests/({_REQUEST_ID_PATTERN})")
_API_DECISION_PATH_RE = re.compile(rf"/api/requests/({_REQUEST_ID_PATTERN})/(approve|reject)")
_APPROVAL_PAGE_PATH_RE = re.compile(rf"/approve/({_REQUEST_ID_PATTERN})")
_SEC1_HEX_RE = re.compile(r"04[0-9a-fA-F]{128}")
_RP_ID_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_NUMERIC_LABEL_RE = re.compile(r"0x[0-9a-f]*|[0-9]+")
_ORIGIN_PORT_RE = re.compile(r"[1-9][0-9]{0,4}")
_CONTENT_LENGTH_RE = re.compile(r"[0-9]{1,10}")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_MAX_DRAIN_BYTES = 65_536

# NIST P-256 field prime and curve coefficient b (a = -3).
_P256_P = int("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
_P256_B = int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)

_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Cache-Control", "no-store"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
)


class RemoteApprovalError(ValueError):
    """Request-level failure that carries the HTTP status the service answers with."""

    def __init__(self, status: HTTPStatus, message: str) -> None:
        super().__init__(message)
        self.status: HTTPStatus = status


def _bad_request(message: str) -> RemoteApprovalError:
    return RemoteApprovalError(HTTPStatus.BAD_REQUEST, message)


def _epoch_now() -> int:
    return int(time.time())


def _reject_json_constant(name: str) -> Any:
    raise ValueError(f"non-finite JSON number {name} is not allowed")


def _decode_json_object(raw: bytes) -> dict[str, Any]:
    """Parse a UTF-8 JSON object strictly: no duplicate keys, ``NaN`` or ``Infinity``."""
    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicate_keys_hook,
            parse_constant=_reject_json_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise _bad_request(f"malformed JSON body: {exc}") from exc
    if not isinstance(parsed, dict):
        raise _bad_request("JSON body must be an object")
    _reject_surrogates(parsed, "JSON body")
    return parsed


def _contains_surrogate(value: object) -> bool:
    """Return ``True`` if any string or mapping key inside ``value`` holds a lone surrogate.

    Lone UTF-16 surrogates (U+D800..U+DFFF) are valid in JSON escapes but not
    in UTF-8 (RFC 7493 I-JSON), so they would crash every later encode.
    """
    stack: list[object] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str) and _SURROGATE_RE.search(item):
            return True
        if isinstance(item, Mapping):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return False


def _reject_surrogates(value: object, what: str) -> None:
    if _contains_surrogate(value):
        raise _bad_request(f"{what} must not contain lone UTF-16 surrogates")


def _reject_unknown_fields(fields: Mapping[str, Any], allowed: frozenset[str]) -> None:
    unknown = sorted(str(key) for key in fields if key not in allowed)
    if unknown:
        raise _bad_request(f"unknown fields: {unknown}")


def _strip_brackets(value: str) -> str:
    if value.startswith("[") and value.endswith("]"):
        return value[1:-1]
    return value


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(_strip_brackets(value))
    except ValueError:
        return False
    return True


def _is_loopback_host(host: str) -> bool:
    lowered = host.strip().lower()
    if lowered == "localhost" or lowered.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(_strip_brackets(lowered)).is_loopback
    except ValueError:
        return False


def _check_domain_name(name: str, what: str) -> None:
    """Fail unless ``name`` is lowercase LDH labels joined by single dots (no IP shorthand)."""
    labels = name.split(".")
    if not name or len(name) > 253 or not all(_RP_ID_LABEL_RE.fullmatch(lab) for lab in labels):
        raise ValueError(f"{what} {name!r} is not a valid lowercase domain name")
    if _NUMERIC_LABEL_RE.fullmatch(labels[-1]):
        raise ValueError(f"{what} {name!r} must not end in a numeric label")


def _validate_rp_id(rp_id: object) -> str:
    """Return ``rp_id`` if it is a canonical lowercase domain name (never an IP literal)."""
    if not isinstance(rp_id, str) or not rp_id.strip():
        raise ValueError("rp_id must be a non-empty string")
    if _is_ip_literal(rp_id):
        raise ValueError("rp_id must be a domain name, not an IP address literal (WebAuthn L3)")
    if rp_id != rp_id.lower():
        raise ValueError("rp_id must be canonical lowercase ASCII")
    _check_domain_name(rp_id, "rp_id")
    return rp_id


def _is_on_p256_curve(sec1_hex: str) -> bool:
    x = int(sec1_hex[2:66], 16)
    y = int(sec1_hex[66:], 16)
    if x >= _P256_P or y >= _P256_P:
        return False
    rhs = (x * x * x - 3 * x + _P256_B) % _P256_P
    return (y * y) % _P256_P == rhs


def _validate_trusted_approvers(trusted_approvers: object) -> dict[str, str]:
    """Validate every ``<issuer>[#<kid>] -> 04||x||y`` entry and return a normalized copy."""
    if not isinstance(trusted_approvers, Mapping) or not trusted_approvers:
        raise ValueError("trusted_approvers must be a non-empty mapping")
    pinned: dict[str, str] = {}
    for key, value in trusted_approvers.items():
        if not isinstance(key, str) or not key or any(ch.isspace() for ch in key):
            raise ValueError(f"trusted_approvers key {key!r} must be a non-empty string")
        issuer, sep, kid = key.partition("#")
        if not issuer or (sep and (not kid or "#" in kid)):
            raise ValueError(f"trusted_approvers key {key!r} must be <issuer> or <issuer>#<kid>")
        if not isinstance(value, str) or not _SEC1_HEX_RE.fullmatch(value):
            raise ValueError(f"trusted_approvers[{key!r}] must be 130-char SEC1 hex (04...)")
        if not _is_on_p256_curve(value):
            raise ValueError(f"trusted_approvers[{key!r}] is not a point on the P-256 curve")
        pinned[key] = value.lower()
    return pinned


def _validate_api_token(api_token: object) -> bytes:
    if not isinstance(api_token, str) or not api_token:
        raise ValueError("api_token must be a non-empty string")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in api_token):
        raise ValueError("api_token must contain only visible ASCII characters")
    return api_token.encode("ascii")


def _validate_public_origin(
    public_origin: object,
    *,
    rp_id: str,
    allow_insecure_http: bool,
) -> str:
    """Return the serialized origin (``scheme://host[:port]``) the browser reports.

    The checks mirror ``ParsedOrigin::parse`` in ``qadar-core`` so that a
    configuration accepted here never fails later as an invalid WebAuthn policy.
    """
    if not isinstance(public_origin, str) or not public_origin.strip():
        raise ValueError("public_origin must be a non-empty string")
    origin = public_origin[:-1] if public_origin.endswith("/") else public_origin
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in origin):
        raise ValueError("public_origin must be printable ASCII without whitespace")
    scheme, separator, authority = origin.partition("://")
    if not separator or scheme not in ("http", "https"):
        raise ValueError("public_origin must start with https:// (or http://)")
    if any(ch in authority for ch in "/?#@\\[]"):
        raise ValueError("public_origin must be scheme://host[:port] with no path or userinfo")
    host, has_port, port_text = authority.partition(":")
    if has_port and (not _ORIGIN_PORT_RE.fullmatch(port_text) or int(port_text) > 65535):
        raise ValueError("public_origin port must be 1-65535 without leading zeros")
    _check_domain_name(host, "public_origin host")
    if host != rp_id and not host.endswith(f".{rp_id}"):
        raise ValueError(f"public_origin host {host!r} must equal rp_id or be a subdomain")
    if scheme == "http" and not allow_insecure_http and not _is_loopback_host(host):
        raise ValueError("public_origin must use https:// unless allow_insecure_http is True")
    return origin


def _validate_positive_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _validate_positive_number(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0:
        raise ValueError(f"{name} must be a positive number")
    return float(value)


def _required_text(fields: Mapping[str, Any], name: str) -> str:
    value = fields.get(name)
    if not isinstance(value, str) or not value.strip():
        raise _bad_request(f"{name} must be a non-empty string")
    if len(value) > _MAX_TEXT_FIELD_CHARS:
        raise _bad_request(f"{name} exceeds {_MAX_TEXT_FIELD_CHARS} characters")
    return value


def _optional_text(fields: Mapping[str, Any], name: str) -> str | None:
    value = fields.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise _bad_request(f"{name} must be a string")
    if len(value) > _MAX_TEXT_FIELD_CHARS:
        raise _bad_request(f"{name} exceeds {_MAX_TEXT_FIELD_CHARS} characters")
    return value


def _optional_int(
    fields: Mapping[str, Any],
    name: str,
    *,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    value = fields.get(name)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise _bad_request(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise _bad_request(f"{name} must be between {minimum} and {maximum}")
    return value


def _resolve_action_binding(fields: Mapping[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """Return ``(action_params, action_hash)`` with the hash derived from the parameters."""
    raw_hash = fields.get("action_hash")
    if raw_hash is not None and (not isinstance(raw_hash, str) or not raw_hash.strip()):
        raise _bad_request("action_hash must be a non-empty string")
    if raw_hash is not None and len(raw_hash) > _MAX_TEXT_FIELD_CHARS:
        raise _bad_request(f"action_hash exceeds {_MAX_TEXT_FIELD_CHARS} characters")
    supplied_hash: str = raw_hash or ""

    raw_params = fields.get("action_params")
    if raw_params is None:
        return None, supplied_hash
    if not isinstance(raw_params, dict):
        raise _bad_request("action_params must be a JSON object")
    try:
        computed = compute_action_hash(raw_params)
    except (TypeError, ValueError) as exc:
        raise _bad_request(f"action_params cannot be hashed: {exc}") from exc
    if supplied_hash and supplied_hash != computed:
        raise _bad_request("action_hash does not match compute_action_hash(action_params)")
    return copy.deepcopy(raw_params), computed


def _validate_callback_url(raw: object) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw or len(raw) > _MAX_TEXT_FIELD_CHARS:
        raise _bad_request("callback_url must be a non-empty string")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in raw):
        raise _bad_request("callback_url must be printable ASCII without whitespace")
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise _bad_request(f"invalid callback_url: {exc}") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname or port == 0:
        raise _bad_request("callback_url must be an http:// or https:// URL with a host")
    return raw


def _parse_assertion(assertion: Mapping[str, Any]) -> tuple[str, dict[str, str]]:
    """Validate a browser assertion body and return ``(kid, core assertion mapping)``."""
    if not isinstance(assertion, Mapping):
        raise _bad_request("assertion body must be a JSON object")
    _reject_unknown_fields(assertion, _ASSERTION_FIELDS)
    _reject_surrogates(assertion, "assertion body")
    kid = assertion.get("kid")
    if not isinstance(kid, str) or not kid.strip() or len(kid) > _MAX_KID_CHARS:
        raise _bad_request("kid must be a non-empty string")
    kid = kid.strip()
    if "#" in kid or any(ch.isspace() for ch in kid):
        raise _bad_request("kid must not contain '#' or whitespace")
    client_data_json = assertion.get("clientDataJSON")
    if not isinstance(client_data_json, str) or not client_data_json.strip():
        raise _bad_request("clientDataJSON must be a non-empty JSON string")
    raw_auth_data = assertion.get("authenticatorDataHex")
    raw_signature = assertion.get("signatureHex")
    try:
        auth_data_hex = _parse_nonempty_hex(raw_auth_data, "authenticatorDataHex")
        signature_hex = _parse_nonempty_hex(raw_signature, "signatureHex")
    except ValueError as exc:
        raise _bad_request(str(exc)) from exc
    core_assertion = {
        "authenticator_data_hex": auth_data_hex,
        "client_data_json": client_data_json,
        "signature_hex": signature_hex,
    }
    return kid, core_assertion


@dataclass
class ApprovalRequest:
    """One queued human approval request and its decision state.

    ``status`` is always one of ``pending``, ``approved``, ``rejected`` or
    ``expired``; assigning any other value raises :class:`ValueError`.
    """

    request_id: str
    status: str
    payload: dict[str, Any]
    challenge: str
    action_hash: str
    expires_at: int
    created_at: int = 0
    tool: str | None = None
    action_params: dict[str, Any] | None = None
    summary: str | None = None
    callback_url: str | None = None
    proof_bundle: dict[str, Any] | None = None
    rejection_reason: str | None = None
    callback_status: dict[str, Any] | None = None
    decided_at: int | None = None
    approved_kid: str | None = None

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "status" and (not isinstance(value, str) or value not in _REQUEST_STATUSES):
            raise ValueError(f"invalid approval request status {value!r}")
        object.__setattr__(self, name, value)

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-safe status document served by ``GET /api/requests/<id>``.

        ``callback_url`` is left out because webhook URLs often embed secrets.
        """
        return {
            "request_id": self.request_id,
            "status": self.status,
            "challenge": self.challenge,
            "action_hash": self.action_hash,
            "expires_at": self.expires_at,
            "created_at": self.created_at,
            "decided_at": self.decided_at,
            "payload": copy.deepcopy(self.payload),
            "tool": self.tool,
            "action_params": copy.deepcopy(self.action_params),
            "summary": self.summary,
            "proof_bundle": copy.deepcopy(self.proof_bundle),
            "approved_kid": self.approved_kid,
            "rejection_reason": self.rejection_reason,
            "callback_status": copy.deepcopy(self.callback_status),
        }


class RemoteApprovalServer:
    """Multi-request remote WebAuthn approval service (stdlib ``ThreadingHTTPServer``).

    Endpoints:

    - ``GET /healthz`` (no auth): ``{"status": "ok", "pending": <int>}``.
    - ``POST /api/requests`` (bearer): create a pending request (``201``).
    - ``GET /api/requests`` and ``GET /api/requests/<id>`` (bearer): request state.
    - ``GET /approve/<id>``: self-contained approval page (capability URL).
    - ``POST /api/requests/<id>/approve``: verify a WebAuthn assertion and approve.
    - ``POST /api/requests/<id>/reject``: reject with an optional reason.

    The constructor raises :class:`ValueError` on any invalid setting. Without
    ``public_origin`` a loopback ``host`` serves ``http://<rp_id>:<port>``; any
    other host needs an explicit origin, and that origin must use ``https://``
    unless ``allow_insecure_http`` is ``True``.
    """

    def __init__(
        self,
        *,
        trusted_approvers: Mapping[str, str],
        api_token: str,
        rp_id: str,
        host: str = "127.0.0.1",
        port: int = 0,
        public_origin: str | None = None,
        require_uv: bool = True,
        default_ttl_secs: int = 300,
        max_ttl_secs: int = 3600,
        max_pending_requests: int = 256,
        allow_insecure_http: bool = False,
        now_fn: Callable[[], int] = _epoch_now,
        callback_transport: CallbackTransport | None = None,
        callback_timeout_secs: float = _DEFAULT_CALLBACK_TIMEOUT_SECS,
    ) -> None:
        self._trusted_approvers: dict[str, str] = _validate_trusted_approvers(trusted_approvers)
        self._api_token_bytes: bytes = _validate_api_token(api_token)
        self._rp_id: str = _validate_rp_id(rp_id)
        if not isinstance(host, str) or not host.strip():
            raise ValueError("host must be a non-empty string")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be an integer between 0 and 65535")
        if not isinstance(allow_insecure_http, bool):
            raise ValueError("allow_insecure_http must be a bool")
        if not isinstance(require_uv, bool):
            raise ValueError("require_uv must be a bool")
        if public_origin is None and not _is_loopback_host(host):
            raise ValueError("public_origin is required when host is not a loopback address")
        insecure_default = public_origin is None and not _is_loopback_host(self._rp_id)
        if insecure_default and not allow_insecure_http:
            raise ValueError(
                "a non-loopback rp_id needs an https:// public_origin or allow_insecure_http=True",
            )
        self._public_origin: str | None = None
        if public_origin is not None:
            self._public_origin = _validate_public_origin(
                public_origin,
                rp_id=self._rp_id,
                allow_insecure_http=allow_insecure_http,
            )
        self._default_ttl_secs: int = _validate_positive_int(default_ttl_secs, "default_ttl_secs")
        self._max_ttl_secs: int = _validate_positive_int(max_ttl_secs, "max_ttl_secs")
        if self._default_ttl_secs > self._max_ttl_secs:
            raise ValueError("default_ttl_secs must not exceed max_ttl_secs")
        self._max_pending_requests: int = _validate_positive_int(
            max_pending_requests,
            "max_pending_requests",
        )
        if not callable(now_fn):
            raise ValueError("now_fn must be callable")
        if callback_transport is not None and not callable(callback_transport):
            raise ValueError("callback_transport must be callable or None")
        timeout_secs = _validate_positive_number(callback_timeout_secs, "callback_timeout_secs")

        self._host: str = host
        self._requested_port: int = port
        self._require_uv: bool = require_uv
        self._allow_insecure_http: bool = allow_insecure_http
        self._now_fn: Callable[[], int] = now_fn
        self._callback_transport: CallbackTransport = (
            _default_http_transport if callback_transport is None else callback_transport
        )
        self._callback_timeout_secs: float = timeout_secs

        self._lock = threading.Lock()
        self._requests: dict[str, ApprovalRequest] = {}
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        """Bound TCP port once started, otherwise the configured port."""
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._requested_port

    @property
    def rp_id(self) -> str:
        return self._rp_id

    @property
    def public_origin(self) -> str:
        """Browser origin of the approval page and the only accepted WebAuthn origin."""
        if self._public_origin is not None:
            return self._public_origin
        return f"http://{self._rp_id}:{self.port}"

    @property
    def require_uv(self) -> bool:
        return self._require_uv

    @property
    def max_pending_requests(self) -> int:
        return self._max_pending_requests

    @property
    def default_ttl_secs(self) -> int:
        return self._default_ttl_secs

    @property
    def max_ttl_secs(self) -> int:
        return self._max_ttl_secs

    @property
    def trusted_approvers(self) -> dict[str, str]:
        return dict(self._trusted_approvers)

    @property
    def policy(self) -> WebAuthnPolicy:
        """The :class:`WebAuthnPolicy` used to verify assertions (also for ActionGuard)."""
        return WebAuthnPolicy(
            expected_rp_id=self._rp_id,
            expected_origins=[self.public_origin],
            require_uv=self._require_uv,
        )

    def approval_url(self, request_id: str) -> str:
        """Capability URL a human opens to review and decide ``request_id``."""
        return f"{self.public_origin}/approve/{request_id}"

    # ------------------------------------------------------------------
    # Request state (every mutation happens under ``self._lock``)
    # ------------------------------------------------------------------

    def _now(self) -> int:
        return int(self._now_fn())

    @staticmethod
    def _expire_if_due_locked(record: ApprovalRequest, now: int) -> None:
        if record.status == "pending" and now >= record.expires_at:
            record.status = "expired"

    def _pending_count_locked(self, now: int) -> int:
        count = 0
        for record in self._requests.values():
            self._expire_if_due_locked(record, now)
            if record.status == "pending":
                count += 1
        return count

    def _prune_locked(self, now: int) -> None:
        cutoff = now - _FINISHED_RETENTION_SECS
        stale: list[str] = []
        for request_id, record in self._requests.items():
            finished_at = record.expires_at if record.decided_at is None else record.decided_at
            if record.status != "pending" and finished_at <= cutoff:
                stale.append(request_id)
        for request_id in stale:
            del self._requests[request_id]

    def _lookup_locked(self, request_id: str) -> ApprovalRequest:
        record = self._requests.get(request_id) if isinstance(request_id, str) else None
        if record is None:
            raise RemoteApprovalError(HTTPStatus.NOT_FOUND, "unknown approval request")
        return record

    def _ensure_decidable_locked(self, record: ApprovalRequest, now: int) -> None:
        self._expire_if_due_locked(record, now)
        if record.status == "expired":
            raise RemoteApprovalError(HTTPStatus.GONE, "approval request has expired")
        if record.status != "pending":
            raise RemoteApprovalError(
                HTTPStatus.CONFLICT,
                f"approval request is already {record.status}",
            )

    def pending_count(self) -> int:
        """Number of pending, non-expired requests."""
        with self._lock:
            return self._pending_count_locked(self._now())

    def create_request(self, fields: Mapping[str, Any]) -> ApprovalRequest:
        """Validate ``fields`` and queue a new pending request; return a snapshot.

        Raises :class:`RemoteApprovalError` (a :class:`ValueError`) with status
        ``400`` for invalid fields and ``429`` once ``max_pending_requests``
        pending, non-expired requests exist.
        """
        if not isinstance(fields, Mapping):
            raise _bad_request("request body must be a JSON object")
        _reject_unknown_fields(fields, _REQUEST_FIELDS)
        _reject_surrogates(fields, "request fields")
        issuer = _required_text(fields, "issuer")
        predicate = _required_text(fields, "predicate")
        entity_key = _required_text(fields, "entity_key")
        tool = _optional_text(fields, "tool")
        summary = _optional_text(fields, "summary")
        raw_state_hash = _optional_text(fields, "state_hash")
        if raw_state_hash is not None and not raw_state_hash.strip():
            raise _bad_request("state_hash must be a non-empty string when provided")
        state_hash = raw_state_hash or ""
        aud = _optional_text(fields, "aud") or ""
        run_id = _optional_text(fields, "run_id") or f"remote-{secrets.token_hex(8)}"
        action_params, action_hash = _resolve_action_binding(fields)
        if not state_hash and not action_hash:
            raise _bad_request("specify at least one of state_hash, action_hash or action_params")
        seq = _optional_int(fields, "seq", default=1, minimum=0, maximum=_MAX_SEQ)
        ttl_secs = _optional_int(
            fields,
            "ttl_secs",
            default=self._default_ttl_secs,
            minimum=1,
            maximum=self._max_ttl_secs,
        )
        callback_url = _validate_callback_url(fields.get("callback_url"))

        now = self._now()
        expires_at = now + ttl_secs
        try:
            payload = build_approval_payload(
                issuer=issuer,
                predicate=predicate,
                entity_key=entity_key,
                state_hash=state_hash,
                run_id=run_id,
                seq=seq,
                exp=expires_at,
                action_hash=action_hash,
                aud=aud,
            )
        except ValueError as exc:
            raise _bad_request(str(exc)) from exc
        challenge = compute_webauthn_challenge(payload)

        with self._lock:
            self._prune_locked(now)
            if self._pending_count_locked(now) >= self._max_pending_requests:
                raise RemoteApprovalError(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    f"pending request limit reached ({self._max_pending_requests})",
                )
            request_id = secrets.token_urlsafe(24)
            while request_id in self._requests:
                request_id = secrets.token_urlsafe(24)
            record = ApprovalRequest(
                request_id=request_id,
                status="pending",
                payload=payload,
                challenge=challenge,
                action_hash=action_hash,
                expires_at=expires_at,
                created_at=now,
                tool=tool,
                action_params=action_params,
                summary=summary,
                callback_url=callback_url,
            )
            self._requests[request_id] = record
            return copy.deepcopy(record)

    def get_request(self, request_id: str) -> ApprovalRequest:
        """Return a snapshot of ``request_id``; an overdue pending request becomes expired."""
        with self._lock:
            record = self._lookup_locked(request_id)
            self._expire_if_due_locked(record, self._now())
            return copy.deepcopy(record)

    def list_requests(self) -> list[ApprovalRequest]:
        """Return snapshots of every stored request, oldest first."""
        with self._lock:
            self._pending_count_locked(self._now())
            records = sorted(self._requests.values(), key=lambda item: item.created_at)
            return [copy.deepcopy(record) for record in records]

    def _resolve_approver_key(self, issuer: str, kid: str) -> str:
        pubkey = self._trusted_approvers.get(f"{issuer}#{kid}")
        if pubkey is None and "#" not in issuer:
            # A '#' in the issuer must never match an '<issuer>#<kid>' pin as a bare issuer.
            pubkey = self._trusted_approvers.get(issuer)
        if pubkey is None:
            raise RemoteApprovalError(
                HTTPStatus.FORBIDDEN,
                f"no pinned approver key for {issuer}#{kid}",
            )
        return pubkey

    def _kid_hint(self, issuer: str) -> str:
        kids: list[str] = []
        for key in self._trusted_approvers:
            key_issuer, sep, kid = key.partition("#")
            if sep and key_issuer == issuer:
                kids.append(kid)
        return min(kids) if kids else ""

    def approve_request(self, request_id: str, assertion: Mapping[str, Any]) -> ApprovalRequest:
        """Verify a WebAuthn assertion for ``request_id`` and approve it exactly once.

        Status codes on :class:`RemoteApprovalError`: ``400`` malformed body,
        ``403`` unpinned key or failed verification, ``404`` unknown request,
        ``409`` already decided and ``410`` expired.
        """
        kid, core_assertion = _parse_assertion(assertion)
        with self._lock:
            record = self._lookup_locked(request_id)
            self._ensure_decidable_locked(record, self._now())
            issuer = str(record.payload["issuer"])
            challenge = record.challenge
            payload = copy.deepcopy(record.payload)

        pubkey = self._resolve_approver_key(issuer, kid)
        policy = self.policy
        valid, error = verify_webauthn(core_assertion, pubkey, challenge, policy)
        if not valid:
            raise RemoteApprovalError(
                HTTPStatus.FORBIDDEN,
                f"WebAuthn assertion rejected: {error}",
            )
        envelope: dict[str, Any] = {
            "alg": "webauthn-es256",
            "kid": kid,
            "payload": payload,
            "signature_hex": core_assertion["signature_hex"],
            "webauthn": dict(core_assertion),
        }
        proof_bundle = self._verified_proof_bundle(envelope, pubkey, challenge, policy)

        with self._lock:
            record = self._lookup_locked(request_id)
            now = self._now()
            self._ensure_decidable_locked(record, now)
            record.status = "approved"
            record.proof_bundle = proof_bundle
            record.approved_kid = kid
            record.decided_at = now
            callback_url = record.callback_url

        if callback_url is not None:
            self._deliver_callback(
                request_id,
                callback_url,
                {
                    "event": "approval.approved",
                    "request_id": request_id,
                    "status": "approved",
                    "proof_bundle": copy.deepcopy(proof_bundle),
                },
            )
        return self.get_request(request_id)

    @staticmethod
    def _verified_proof_bundle(
        envelope: dict[str, Any],
        pubkey: str,
        challenge: str,
        policy: WebAuthnPolicy,
    ) -> dict[str, Any]:
        """Round-trip ``envelope`` through :class:`ProofBundle` and verify it again."""
        bundle = ProofBundle.from_json(ProofBundle([envelope]).to_json())
        stored = bundle.attestations[0]
        recomputed = compute_webauthn_challenge(stored["payload"])
        valid, error = verify_webauthn(stored["webauthn"], pubkey, challenge, policy)
        if not hmac.compare_digest(recomputed, challenge) or not valid:
            raise RemoteApprovalError(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                f"stored proof bundle failed verification: {error}",
            )
        return {"attestations": bundle.attestations}

    def reject_request(self, request_id: str, reason: str | None = None) -> ApprovalRequest:
        """Reject ``request_id`` exactly once (``404``, ``409`` or ``410`` otherwise)."""
        if reason is not None:
            if not isinstance(reason, str) or len(reason) > _MAX_REASON_CHARS:
                raise _bad_request(f"reason must be a string of at most {_MAX_REASON_CHARS} chars")
            _reject_surrogates(reason, "reason")
            reason = reason.strip() or None
        with self._lock:
            record = self._lookup_locked(request_id)
            now = self._now()
            self._ensure_decidable_locked(record, now)
            record.status = "rejected"
            record.rejection_reason = reason
            record.decided_at = now
            callback_url = record.callback_url

        if callback_url is not None:
            self._deliver_callback(
                request_id,
                callback_url,
                {
                    "event": "approval.rejected",
                    "request_id": request_id,
                    "status": "rejected",
                    "reason": reason,
                },
            )
        return self.get_request(request_id)

    def _deliver_callback(self, request_id: str, url: str, event: dict[str, Any]) -> None:
        """POST ``event`` to ``url`` outside the lock and record the outcome.

        The decision is already committed: a failed delivery is recorded in
        ``callback_status`` and never rolls the decision back. The body is
        signed with ``X-Qadar-Signature: sha256=HMAC-SHA256(api_token, body)``.
        """
        timeout = self._callback_timeout_secs
        outcome: dict[str, Any]
        try:
            body = json.dumps(event, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
            raw = body.encode("utf-8")
            signature = hmac.new(self._api_token_bytes, raw, hashlib.sha256).hexdigest()
            headers = {
                "Content-Type": "application/json",
                "User-Agent": "qadar-remote-approval",
                "X-Qadar-Event": str(event["event"]),
                "X-Qadar-Signature": f"sha256={signature}",
            }
            status_code = int(self._callback_transport(url, raw, headers, timeout))
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            outcome = {"delivered": False, "status_code": None, "error": error}
        else:
            delivered = 200 <= status_code < 300
            outcome = {
                "delivered": delivered,
                "status_code": status_code,
                "error": None if delivered else f"callback answered HTTP {status_code}",
            }
        with self._lock:
            record = self._requests.get(request_id)
            if record is not None:
                record.callback_status = outcome

    def _check_bearer(self, header: str | None) -> None:
        provided = ""
        if isinstance(header, str):
            scheme, _, credential = header.strip().partition(" ")
            if scheme.lower() == "bearer":
                provided = credential.strip()
        expected = self._api_token_bytes
        if not provided or not hmac.compare_digest(provided.encode("utf-8", "replace"), expected):
            raise RemoteApprovalError(HTTPStatus.UNAUTHORIZED, "missing or invalid bearer token")

    def _creation_document(self, record: ApprovalRequest) -> dict[str, Any]:
        return {
            "request_id": record.request_id,
            "status": record.status,
            "approval_url": self.approval_url(record.request_id),
            "challenge": record.challenge,
            "action_hash": record.action_hash,
            "expires_at": record.expires_at,
            "payload": copy.deepcopy(record.payload),
        }

    def _render_page(self, record: ApprovalRequest, nonce: str) -> str:
        return _render_approval_page(
            record,
            rp_id=self._rp_id,
            kid_hint=self._kid_hint(str(record.payload["issuer"])),
            require_uv=self._require_uv,
            nonce=nonce,
        )

    # ------------------------------------------------------------------
    # HTTP lifecycle
    # ------------------------------------------------------------------

    def _build_handler_class(self) -> type[BaseHTTPRequestHandler]:
        # ``do_GET``/``do_POST`` are the dispatch names BaseHTTPRequestHandler looks up.
        namespace: dict[str, Any] = {
            "owner": self,
            "do_GET": _RemoteApprovalHandler.route_get,
            "do_POST": _RemoteApprovalHandler.route_post,
        }
        handler = type("_BoundRemoteApprovalHandler", (_RemoteApprovalHandler,), namespace)
        return cast("type[BaseHTTPRequestHandler]", handler)

    def start(self) -> RemoteApprovalServer:
        """Bind the HTTP server and serve on a daemon thread."""
        if self._httpd is not None:
            return self
        server_class = _IPv6HTTPServer if ":" in self._host else _IPv4HTTPServer
        httpd = server_class((self._host, self._requested_port), self._build_handler_class())
        thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="qadar-remote-approval-server",
            daemon=True,
        )
        self._httpd = httpd
        self._thread = thread
        thread.start()
        return self

    def stop(self) -> None:
        """Stop serving and release the listening socket."""
        httpd = self._httpd
        thread = self._thread
        self._httpd = None
        self._thread = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    def __enter__(self) -> RemoteApprovalServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


class _IPv4HTTPServer(ThreadingHTTPServer):
    daemon_threads = True


class _IPv6HTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    address_family = socket.AF_INET6


def _content_security_policy(nonce: str) -> str:
    directives = [
        "default-src 'none'",
        f"script-src 'nonce-{nonce}'",
        f"style-src 'nonce-{nonce}'",
        "connect-src 'self'",
        "img-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ]
    return "; ".join(directives)


class _RemoteApprovalHandler(BaseHTTPRequestHandler):
    """Routes HTTP requests onto :class:`RemoteApprovalServer` methods."""

    owner: RemoteApprovalServer
    _body_consumed: bool = False
    server_version = "qadar-remote-approval"
    sys_version = ""
    timeout = _HANDLER_TIMEOUT_SECS

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(
        self,
        status: HTTPStatus,
        body: bytes,
        content_type: str,
        extra_headers: Sequence[tuple[str, str]] = (),
    ) -> None:
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (*_SECURITY_HEADERS, *extra_headers):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(
        self,
        status: HTTPStatus,
        data: Mapping[str, Any],
        extra_headers: Sequence[tuple[str, str]] = (),
    ) -> None:
        raw = json.dumps(dict(data), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self._send(status, raw, "application/json; charset=utf-8", extra_headers)

    def _send_error(self, exc: RemoteApprovalError) -> None:
        extra: list[tuple[str, str]] = []
        if exc.status == HTTPStatus.UNAUTHORIZED:
            extra.append(("WWW-Authenticate", 'Bearer realm="qadar-approval"'))
        self._send_json(exc.status, {"error": str(exc)}, extra)

    def _send_internal_error(self) -> None:
        self.close_connection = True
        self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal server error"})

    def _body_length(self) -> int:
        """Validate request framing and return the declared body length (0 when absent).

        Refuses ``Transfer-Encoding``, repeated or non-decimal ``Content-Length``
        headers and bodies above 1 MiB.
        """
        if self.headers.get("Transfer-Encoding") is not None:
            self.close_connection = True
            raise _bad_request("Transfer-Encoding is not supported; send Content-Length")
        values = self.headers.get_all("Content-Length") or []
        if len(values) > 1:
            self.close_connection = True
            raise _bad_request("multiple Content-Length headers")
        if not values:
            return 0
        raw_length = values[0].strip()
        if not _CONTENT_LENGTH_RE.fullmatch(raw_length):
            self.close_connection = True
            raise _bad_request("invalid Content-Length header")
        length = int(raw_length)
        if length > _MAX_REQUEST_BODY_BYTES:
            self.close_connection = True
            raise RemoteApprovalError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"request body exceeds {_MAX_REQUEST_BODY_BYTES} bytes",
            )
        return length

    def _read_body(self) -> bytes:
        """Read exactly ``Content-Length`` bytes (``b""`` when absent); short reads fail."""
        self._body_consumed = True
        length = self._body_length()
        if not length:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            self.close_connection = True
            raise _bad_request("request body is shorter than Content-Length")
        return data

    def _drain_unread_body(self) -> None:
        """Discard a small unread body before an early error response.

        Closing a socket with unread input makes the kernel send a reset, which
        can destroy the error response before the client reads it. Bodies above
        64 KiB are not read; the connection is closed instead.
        """
        if self._body_consumed:
            return
        self._body_consumed = True
        try:
            length = self._body_length()
        except RemoteApprovalError:
            return
        if 0 < length <= _MAX_DRAIN_BYTES:
            self.rfile.read(length)
        elif length:
            self.close_connection = True

    def route_get(self) -> None:
        path = urlsplit(self.path).path
        try:
            self._dispatch_get(path)
        except RemoteApprovalError as exc:
            self._send_error(exc)
        except Exception:
            self._send_internal_error()

    def route_post(self) -> None:
        path = urlsplit(self.path).path
        self._body_consumed = False
        try:
            self._dispatch_post(path)
        except RemoteApprovalError as exc:
            self._drain_unread_body()
            self._send_error(exc)
        except Exception:
            self._send_internal_error()

    def _dispatch_get(self, path: str) -> None:
        owner = self.owner
        if path == "/healthz":
            self._send_json(HTTPStatus.OK, {"status": "ok", "pending": owner.pending_count()})
            return
        if path == "/api/requests":
            owner._check_bearer(self.headers.get("Authorization"))
            documents = [record.to_dict() for record in owner.list_requests()]
            self._send_json(HTTPStatus.OK, {"requests": documents})
            return
        match = _API_REQUEST_PATH_RE.fullmatch(path)
        if match is not None:
            owner._check_bearer(self.headers.get("Authorization"))
            self._send_json(HTTPStatus.OK, owner.get_request(match.group(1)).to_dict())
            return
        match = _APPROVAL_PAGE_PATH_RE.fullmatch(path)
        if match is not None:
            record = owner.get_request(match.group(1))
            if record.status == "expired":
                raise RemoteApprovalError(HTTPStatus.GONE, "approval request has expired")
            nonce = secrets.token_urlsafe(18)
            page = owner._render_page(record, nonce).encode("utf-8")
            headers = [
                ("Content-Security-Policy", _content_security_policy(nonce)),
                ("Permissions-Policy", "publickey-credentials-get=(self)"),
                ("Cross-Origin-Opener-Policy", "same-origin"),
            ]
            self._send(HTTPStatus.OK, page, "text/html; charset=utf-8", headers)
            return
        raise RemoteApprovalError(HTTPStatus.NOT_FOUND, "not found")

    def _dispatch_post(self, path: str) -> None:
        owner = self.owner
        if path == "/api/requests":
            # Authenticate before reading any untrusted body bytes.
            owner._check_bearer(self.headers.get("Authorization"))
            raw_body = self._read_body()
            if not raw_body:
                raise _bad_request("request body must be a non-empty JSON object")
            record = owner.create_request(_decode_json_object(raw_body))
            self._send_json(HTTPStatus.CREATED, owner._creation_document(record))
            return
        match = _API_DECISION_PATH_RE.fullmatch(path)
        if match is None:
            raise RemoteApprovalError(HTTPStatus.NOT_FOUND, "not found")
        request_id, action = match.group(1), match.group(2)
        raw_body = self._read_body()
        if action == "approve":
            if not raw_body:
                raise _bad_request("request body must be a non-empty JSON object")
            record = owner.approve_request(request_id, _decode_json_object(raw_body))
            response: dict[str, Any] = {
                "status": record.status,
                "request_id": record.request_id,
                "proof_bundle": record.proof_bundle,
                "callback_status": record.callback_status,
            }
            self._send_json(HTTPStatus.OK, response)
            return
        body = _decode_json_object(raw_body) if raw_body else {}
        _reject_unknown_fields(body, _REJECT_FIELDS)
        record = owner.reject_request(request_id, body.get("reason"))
        response = {
            "status": record.status,
            "request_id": record.request_id,
            "rejection_reason": record.rejection_reason,
            "callback_status": record.callback_status,
        }
        self._send_json(HTTPStatus.OK, response)


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _display_value(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def _render_approval_page(
    record: ApprovalRequest,
    *,
    rp_id: str,
    kid_hint: str,
    require_uv: bool,
    nonce: str,
) -> str:
    """Render the self-contained approval page; every caller value is HTML-escaped."""
    payload = record.payload
    rows: list[str] = []
    for key, value in sorted((record.action_params or {}).items()):
        name = _esc(key)
        shown = _esc(_display_value(value))
        rows.append(f'<tr><th scope="row">{name}</th><td><code>{shown}</code></td></tr>')
    if not rows:
        rows.append('<tr><td colspan="2">No action parameters supplied.</td></tr>')
    params_rows = "\n".join(rows)

    expires_iso = datetime.fromtimestamp(record.expires_at, tz=timezone.utc).isoformat()
    nonce_attr = _esc(nonce)
    request_id = _esc(record.request_id)
    status = _esc(record.status)
    challenge = _esc(record.challenge)
    rp_attr = _esc(rp_id)
    user_verification = "required" if require_uv else "preferred"
    summary = _esc(record.summary or "An agent is requesting your approval.")
    tool = _esc(record.tool or "(not specified)")
    issuer = _esc(payload.get("issuer", ""))
    predicate = _esc(payload.get("predicate", ""))
    entity_key = _esc(payload.get("entity_key", ""))
    aud = _esc(payload.get("aud", "") or "(none)")
    action_hash = _esc(record.action_hash or "(none)")
    state_hash = _esc(payload.get("state_hash", "") or "(none)")
    expires = _esc(f"{expires_iso} (unix {record.expires_at})")
    kid_value = _esc(kid_hint)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Qadar approval request</title>
<style nonce="{nonce_attr}">{_PAGE_STYLE}</style>
</head>
<body>
<main id="app" data-request-id="{request_id}" data-challenge="{challenge}" data-rp-id="{rp_attr}" data-status="{status}" data-user-verification="{user_verification}">
<h1>Approval request</h1>
<p class="summary">{summary}</p>
<p>Status: <strong id="request-status">{status}</strong></p>
<h2>Action parameters</h2>
<table class="params">
<tbody>
{params_rows}
</tbody>
</table>
<h2>Cryptographic binding</h2>
<dl>
<dt>Tool</dt><dd><code>{tool}</code></dd>
<dt>Issuer</dt><dd><code>{issuer}</code></dd>
<dt>Predicate</dt><dd><code>{predicate}</code></dd>
<dt>Entity key</dt><dd><code>{entity_key}</code></dd>
<dt>Audience</dt><dd><code>{aud}</code></dd>
<dt>Action hash</dt><dd><code>{action_hash}</code></dd>
<dt>State hash</dt><dd><code>{state_hash}</code></dd>
<dt>WebAuthn challenge</dt><dd><code>{challenge}</code></dd>
<dt>Expires at</dt><dd><code>{expires}</code></dd>
</dl>
<label for="kid-input">Passkey key ID (kid)</label>
<input id="kid-input" type="text" value="{kid_value}" autocomplete="off" spellcheck="false">
<label for="reason-input">Rejection reason (optional)</label>
<input id="reason-input" type="text" maxlength="{_MAX_REASON_CHARS}" autocomplete="off">
<div class="actions">
<button id="approve-btn" class="primary" type="button">Approve with passkey</button>
<button id="reject-btn" class="secondary" type="button">Reject</button>
</div>
<div id="status" role="status">Check every parameter above before you decide.</div>
</main>
<script nonce="{nonce_attr}">{_PAGE_SCRIPT}</script>
</body>
</html>
"""


_PAGE_STYLE = """
:root { color-scheme: light dark; --bg: #0b1020; --card: #121a30; --border: #253152;
  --text: #e6ecff; --muted: #93a3c7; --accent: #4f8cff; --ok: #22c55e; --err: #ef4444; }
body { margin: 0; padding: 2rem 1rem; display: flex; justify-content: center;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg); color: var(--text); }
main { width: 100%; max-width: 760px; box-sizing: border-box; padding: 1.5rem 2rem;
  background: var(--card); border: 1px solid var(--border); border-radius: 12px; }
h1 { margin: 0 0 0.5rem; font-size: 1.4rem; }
h2 { margin: 1.5rem 0 0.5rem; font-size: 1.05rem; color: var(--muted); }
p.summary { font-size: 1rem; white-space: pre-wrap; word-break: break-word; }
table.params { width: 100%; border-collapse: collapse; }
table.params th, table.params td { text-align: left; padding: 0.4rem 0.6rem;
  border-bottom: 1px solid var(--border); vertical-align: top; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem;
  word-break: break-all; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.35rem 1rem; }
dt { color: var(--muted); }
dd { margin: 0; }
label { display: block; margin-top: 0.9rem; font-size: 0.85rem; color: var(--muted); }
input { width: 100%; box-sizing: border-box; margin-top: 0.3rem; padding: 0.55rem 0.7rem;
  border-radius: 6px; border: 1px solid var(--border); background: rgba(0, 0, 0, 0.25);
  color: var(--text); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.actions { display: flex; gap: 0.75rem; margin-top: 1.25rem; flex-wrap: wrap; }
button { border: none; border-radius: 8px; padding: 0.7rem 1.1rem; font-size: 0.95rem;
  font-weight: 600; cursor: pointer; }
button:disabled { opacity: 0.5; cursor: not-allowed; }
button.primary { background: var(--accent); color: #fff; }
button.secondary { background: #5b2333; color: var(--text); }
#status { margin-top: 1rem; padding: 0.75rem 0.9rem; border-radius: 8px;
  border: 1px solid var(--border); white-space: pre-wrap; word-break: break-word; }
#status.ok { border-color: var(--ok); color: var(--ok); }
#status.err { border-color: var(--err); color: var(--err); }
"""

_PAGE_SCRIPT = """
"use strict";
(function () {
  const app = document.getElementById("app");
  const requestId = app.dataset.requestId;
  const challenge = app.dataset.challenge;
  const rpId = app.dataset.rpId;
  const userVerification = app.dataset.userVerification;
  const statusEl = document.getElementById("status");
  const requestStatusEl = document.getElementById("request-status");
  const approveBtn = document.getElementById("approve-btn");
  const rejectBtn = document.getElementById("reject-btn");
  const kidInput = document.getElementById("kid-input");
  const reasonInput = document.getElementById("reason-input");
  const basePath = "/api/requests/" + encodeURIComponent(requestId);

  function setStatus(message, kind) {
    statusEl.textContent = message;
    statusEl.className = kind || "";
  }

  function setButtons(enabled) {
    approveBtn.disabled = !enabled;
    rejectBtn.disabled = !enabled;
  }

  function setDecided(label) {
    requestStatusEl.textContent = label;
    setButtons(false);
  }

  function b64urlToBytes(value) {
    const b64 = value.split("-").join("+").split("_").join("/");
    const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function bytesToHex(buffer) {
    return Array.from(new Uint8Array(buffer), function (b) {
      return b.toString(16).padStart(2, "0");
    }).join("");
  }

  async function postJson(path, body) {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      cache: "no-store",
      credentials: "omit"
    });
    let data = {};
    try {
      data = await res.json();
    } catch (err) {
      data = {};
    }
    if (!res.ok) throw new Error(data.error || "HTTP " + res.status);
    return data;
  }

  async function approve() {
    const kid = kidInput.value.trim();
    if (!kid) throw new Error("Enter the key ID (kid) of your enrolled passkey.");
    setStatus("Confirm with your passkey or security key...", "");
    const credential = await navigator.credentials.get({
      publicKey: {
        challenge: b64urlToBytes(challenge),
        rpId: rpId,
        userVerification: userVerification,
        timeout: 120000
      }
    });
    if (!credential || !credential.response) throw new Error("No assertion was returned.");
    const response = credential.response;
    await postJson(basePath + "/approve", {
      kid: kid,
      authenticatorDataHex: bytesToHex(response.authenticatorData),
      clientDataJSON: new TextDecoder("utf-8").decode(response.clientDataJSON),
      signatureHex: bytesToHex(response.signature)
    });
    setDecided("approved");
    setStatus("Approved. The signed proof bundle has been recorded.", "ok");
  }

  async function reject() {
    const reason = reasonInput.value.trim();
    await postJson(basePath + "/reject", reason ? { reason: reason } : {});
    setDecided("rejected");
    setStatus("Rejected. The agent will not receive an approval.", "ok");
  }

  function run(action) {
    setButtons(false);
    action().catch(function (err) {
      setButtons(true);
      setStatus("Error: " + err.message, "err");
    });
  }

  approveBtn.addEventListener("click", function () { run(approve); });
  rejectBtn.addEventListener("click", function () { run(reject); });

  if (app.dataset.status !== "pending") {
    setDecided(app.dataset.status);
    setStatus("This request is already " + app.dataset.status + ".", "");
  }
})();
"""

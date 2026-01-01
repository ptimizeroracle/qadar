"""Offline tests for qadar.remote_approval (issue #43 remote WebAuthn approval micro-UI).

Assertions are signed with a pure-Python P-256 ECDSA helper (hashlib plus
integer arithmetic) and verified by the real ``qadar_core`` WebAuthn verifier.
Every HTTP test talks to a server bound to port 0 on 127.0.0.1.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import http.client
import json
import socket
import threading
import urllib.request
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

import qadar
from qadar import (
    ActionGuard,
    ApprovalRequest,
    ProofBundle,
    RemoteApprovalServer,
    compute_action_hash,
    remote_approval,
)
from qadar.cli import main as cli_main
from qadar.remote_approval import RemoteApprovalError
from qadar.sinks import _default_http_transport, _NoRedirectHandler
from qadar.webauthn import WebAuthnPolicy, compute_webauthn_challenge, verify_webauthn

NOW = 1_765_000_000
TOKEN = "s3cr3t-approval-token-0123456789abcdef"
AUTH = f"Bearer {TOKEN}"
ISSUER = "human-approver"
KID = "passkey-1"
PUBLIC_ORIGIN = "http://localhost:8443"
REFUND_5 = {"amount_cents": 500, "currency": "USD", "order_id": "ord-1"}
REFUND_50K = {"amount_cents": 5_000_000, "currency": "USD", "order_id": "ord-1"}
_OMIT = object()

# ---------------------------------------------------------------------------
# Pure-Python NIST P-256 ECDSA (test-only signer; never used for production keys)
# ---------------------------------------------------------------------------

_P = int("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
_N = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
_B = int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
_GX = int("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
_GY = int("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)
_G = (_GX, _GY)


def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1 - 3) * pow(2 * y1, -1, _P) % _P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (slope * slope - x1 - x2) % _P
    y3 = (slope * (x1 - x3) - y1) % _P
    return (x3, y3)


def _scalar_mult(scalar: int, point: tuple[int, int]) -> tuple[int, int] | None:
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _der_integer(value: int) -> bytes:
    raw = value.to_bytes(32, "big").lstrip(b"\x00") or b"\x00"
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _ecdsa_verify(point: tuple[int, int], message: bytes, r: int, s: int) -> bool:
    if not (1 <= r < _N and 1 <= s < _N):
        return False
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, _N)
    total = _point_add(_scalar_mult(e * w % _N, _G), _scalar_mult(r * w % _N, point))
    return total is not None and total[0] % _N == r


class _P256Key:
    """Deterministic P-256 key derived from a seed string."""

    def __init__(self, seed: str) -> None:
        digest = hashlib.sha256(seed.encode("utf-8")).digest()
        self.secret = int.from_bytes(digest, "big") % (_N - 1) + 1
        point = _scalar_mult(self.secret, _G)
        assert point is not None
        self.point = point

    @property
    def sec1_hex(self) -> str:
        x, y = self.point
        return "04" + x.to_bytes(32, "big").hex() + y.to_bytes(32, "big").hex()

    def sign_rs(self, message: bytes) -> tuple[int, int]:
        digest = hashlib.sha256(message).digest()
        e = int.from_bytes(digest, "big")
        key_bytes = self.secret.to_bytes(32, "big")
        counter = 0
        while True:
            nonce_material = digest + counter.to_bytes(4, "big")
            counter += 1
            k = int.from_bytes(hmac.new(key_bytes, nonce_material, hashlib.sha256).digest(), "big")
            k %= _N
            if k == 0:
                continue
            kg = _scalar_mult(k, _G)
            assert kg is not None
            r = kg[0] % _N
            s = pow(k, -1, _N) * (e + r * self.secret) % _N
            if r and s:
                # Low-S form is accepted by every strict P-256 verifier.
                return r, min(s, _N - s)

    def sign(self, message: bytes, *, der: bool = True) -> str:
        r, s = self.sign_rs(message)
        if der:
            body = _der_integer(r) + _der_integer(s)
            return (b"\x30" + bytes([len(body)]) + body).hex()
        return r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex()


APPROVER = _P256Key("qadar-remote-approval-approver")
OTHER_APPROVER = _P256Key("qadar-remote-approval-other")
PINNED = {f"{ISSUER}#{KID}": APPROVER.sec1_hex}


def _assertion(
    key: _P256Key,
    *,
    challenge: str,
    origin: str,
    rp_id: str = "localhost",
    kid: str = KID,
    flags: int = 0x05,
    sign_count: int = 1,
    der: bool = True,
    cd_type: str = "webauthn.get",
) -> dict[str, str]:
    client_data = json.dumps(
        {"type": cd_type, "challenge": challenge, "origin": origin, "crossOrigin": False},
        separators=(",", ":"),
    )
    rp_id_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    auth_data = rp_id_hash + bytes([flags]) + sign_count.to_bytes(4, "big")
    signed = auth_data + hashlib.sha256(client_data.encode("utf-8")).digest()
    return {
        "kid": kid,
        "authenticatorDataHex": auth_data.hex(),
        "clientDataJSON": client_data,
        "signatureHex": key.sign(signed, der=der),
    }


# ---------------------------------------------------------------------------
# Server and HTTP helpers
# ---------------------------------------------------------------------------


class _Clock:
    def __init__(self, now: int = NOW) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


def _make_server(**overrides: Any) -> RemoteApprovalServer:
    kwargs: dict[str, Any] = {
        "trusted_approvers": dict(PINNED),
        "api_token": TOKEN,
        "rp_id": "localhost",
        "host": "127.0.0.1",
        "port": 0,
        "now_fn": lambda: NOW,
    }
    kwargs.update(overrides)
    return RemoteApprovalServer(**kwargs)


def _offline_server(**overrides: Any) -> RemoteApprovalServer:
    """Unstarted server with a fixed origin for direct Python API calls."""
    overrides.setdefault("public_origin", PUBLIC_ORIGIN)
    return _make_server(**overrides)


@contextmanager
def _running(**overrides: Any) -> Iterator[RemoteApprovalServer]:
    server = _make_server(**overrides)
    server.start()
    try:
        yield server
    finally:
        server.stop()


def _http(
    server: RemoteApprovalServer,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    json_body: Any = _OMIT,
    auth: str | None = AUTH,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    request_headers = dict(headers or {})
    if auth is not None:
        request_headers["Authorization"] = auth
    if json_body is not _OMIT:
        body = json.dumps(json_body).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=request_headers)
        response = conn.getresponse()
        data = response.read()
        response_headers = {name.lower(): value for name, value in response.getheaders()}
        return response.status, response_headers, data
    finally:
        conn.close()


def _request_fields(**fields: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "issuer": ISSUER,
        "predicate": "human_approved",
        "entity_key": "ord-1",
        "tool": "billing.refund",
        "action_params": dict(REFUND_5),
        "summary": "Refund $5.00 for order ord-1",
    }
    body.update(fields)
    return {key: value for key, value in body.items() if value is not _OMIT}


def _create(server: RemoteApprovalServer, **fields: Any) -> dict[str, Any]:
    status, _, data = _http(server, "POST", "/api/requests", json_body=_request_fields(**fields))
    assert status == 201, data
    created: dict[str, Any] = json.loads(data)
    return created


def _get_status(server: RemoteApprovalServer, request_id: str) -> dict[str, Any]:
    status, _, data = _http(server, "GET", f"/api/requests/{request_id}")
    assert status == 200, data
    document: dict[str, Any] = json.loads(data)
    return document


def _post_decision(
    server: RemoteApprovalServer,
    request_id: str,
    action: str,
    body: Any,
) -> tuple[int, dict[str, Any]]:
    path = f"/api/requests/{request_id}/{action}"
    status, _, data = _http(server, "POST", path, json_body=body, auth=None)
    return status, json.loads(data)


def _approve(
    server: RemoteApprovalServer,
    created: dict[str, Any],
    key: _P256Key = APPROVER,
    **assertion_overrides: Any,
) -> tuple[int, dict[str, Any]]:
    assertion_overrides.setdefault("challenge", created["challenge"])
    assertion_overrides.setdefault("origin", server.public_origin)
    assertion = _assertion(key, **assertion_overrides)
    return _post_decision(server, created["request_id"], "approve", assertion)


def _valid_assertion(server: RemoteApprovalServer, created: dict[str, Any]) -> dict[str, str]:
    return _assertion(APPROVER, challenge=created["challenge"], origin=server.public_origin)


def _refund_guard(policy: WebAuthnPolicy) -> ActionGuard:
    return ActionGuard(
        trusted_issuers={f"{ISSUER}#{KID}": APPROVER.sec1_hex},
        rules="builtin:proof-carrying-refund",
        webauthn_policy=policy,
    )


# ---------------------------------------------------------------------------
# Pure-Python signer sanity
# ---------------------------------------------------------------------------


def test_pure_python_p256_signer_round_trips_and_matches_core_verifier() -> None:
    message = b"qadar remote approval"
    r, s = APPROVER.sign_rs(message)
    assert _ecdsa_verify(APPROVER.point, message, r, s)
    assert not _ecdsa_verify(APPROVER.point, message + b"!", r, s)
    assert not _ecdsa_verify(OTHER_APPROVER.point, message, r, s)
    x, y = APPROVER.point
    assert (y * y - (x * x * x - 3 * x + _B)) % _P == 0

    challenge = compute_webauthn_challenge({"k": "v"})
    policy = WebAuthnPolicy(expected_rp_id="localhost", expected_origins=[PUBLIC_ORIGIN])
    assertion = _assertion(APPROVER, challenge=challenge, origin=PUBLIC_ORIGIN)
    core_assertion = {
        "authenticator_data_hex": assertion["authenticatorDataHex"],
        "client_data_json": assertion["clientDataJSON"],
        "signature_hex": assertion["signatureHex"],
    }
    assert verify_webauthn(core_assertion, APPROVER.sec1_hex, challenge, policy) == (True, None)
    ok, err = verify_webauthn(core_assertion, OTHER_APPROVER.sec1_hex, challenge, policy)
    assert ok is False and err is not None


# ---------------------------------------------------------------------------
# Constructor validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "trusted_approvers",
    [
        {},
        [],
        None,
        "human-approver",
        {"": APPROVER.sec1_hex},
        {"human-approver#": APPROVER.sec1_hex},
        {"#passkey-1": APPROVER.sec1_hex},
        {"human-approver#a#b": APPROVER.sec1_hex},
        {"human approver": APPROVER.sec1_hex},
        {"human-approver": ""},
        {"human-approver": APPROVER.sec1_hex[:-1]},
        {"human-approver": APPROVER.sec1_hex[2:]},
        {"human-approver": "02" + APPROVER.sec1_hex[2:66]},
        {"human-approver": "04" + "zz" * 64},
        {"human-approver": "04" + "00" * 31 + "01" + "00" * 31 + "01"},
        {"human-approver": 1234},
        {"human-approver#passkey-1": APPROVER.sec1_hex, "other": "04" + "ab" * 64},
    ],
    ids=[
        "empty",
        "list",
        "none",
        "string",
        "empty-key",
        "empty-kid",
        "empty-issuer",
        "double-hash",
        "space-in-key",
        "empty-value",
        "odd-length",
        "missing-04-prefix",
        "compressed-point",
        "non-hex",
        "off-curve",
        "non-string-value",
        "one-bad-entry",
    ],
)
def test_constructor_rejects_invalid_trusted_approvers(trusted_approvers: Any) -> None:
    with pytest.raises(ValueError):
        _make_server(trusted_approvers=trusted_approvers)


def test_constructor_accepts_issuer_and_kid_keys_and_normalizes_hex() -> None:
    server = _make_server(
        trusted_approvers={
            f"{ISSUER}#{KID}": APPROVER.sec1_hex.upper(),
            "ops-approver": OTHER_APPROVER.sec1_hex,
        },
    )
    assert server.trusted_approvers == {
        f"{ISSUER}#{KID}": APPROVER.sec1_hex,
        "ops-approver": OTHER_APPROVER.sec1_hex,
    }


@pytest.mark.parametrize(
    "api_token",
    ["", "   ", "tok en", "token\n", None, 12345, "tok\u00e9n"],
    ids=["empty", "blank", "space", "newline", "none", "int", "non-ascii"],
)
def test_constructor_rejects_invalid_api_token(api_token: Any) -> None:
    with pytest.raises(ValueError):
        _make_server(api_token=api_token)


@pytest.mark.parametrize(
    "rp_id",
    [
        "127.0.0.1",
        "::1",
        "[::1]",
        "10.0.0.7",
        "192.168.1.10",
        "2001:db8::1",
        "127.1",
        "",
        "   ",
        "Localhost",
        "exa mple.com",
        "example.com:8443",
        "https://example.com",
        "-bad.example.com",
        "bad..example.com",
        None,
        42,
    ],
)
def test_constructor_rejects_invalid_rp_id(rp_id: Any) -> None:
    with pytest.raises(ValueError):
        _make_server(rp_id=rp_id)


@pytest.mark.parametrize("rp_id", ["localhost", "approvals.example.com", "xn--bcher-kva.example"])
def test_constructor_accepts_domain_rp_ids(rp_id: str) -> None:
    server = _make_server(rp_id=rp_id, public_origin=f"https://{rp_id}")
    assert server.rp_id == rp_id
    assert server.policy.expected_rp_id == rp_id


@pytest.mark.parametrize(
    "public_origin",
    [
        "http://approvals.example.com",
        "http://approvals.example.com:8080",
        "ftp://approvals.example.com",
        "https://",
        "https://approvals.example.com/approve",
        "https://approvals.example.com?x=1",
        "https://approvals.example.com#frag",
        "https://user@approvals.example.com",
        "https://evil.example",
        "https://approvals.example.com.evil.example",
        "approvals.example.com",
        "https://APPROVALS.example.com",
        "HTTPS://approvals.example.com",
        "https://approvals.example.com:0",
        "https://approvals.example.com:99999",
        "https://approvals.example.com /",
        "",
        "https://approvals.example.com:0443",
        "https://approvals.example.com:",
        "https://approvals.example.com:+443",
        "https://approvals.example.com:443:443",
        "https://bad..approvals.example.com",
        "https://-bad.approvals.example.com",
        "https://bad_.approvals.example.com",
        "https://.approvals.example.com",
        "https://approvals.example.com.",
        "https://[::1]",
        "https://approvals.example.com\\x",
    ],
)
def test_constructor_rejects_insecure_or_malformed_public_origin(public_origin: str) -> None:
    with pytest.raises(ValueError):
        _make_server(
            rp_id="approvals.example.com",
            host="0.0.0.0",
            public_origin=public_origin,
        )


@pytest.mark.parametrize(
    ("public_origin", "expected"),
    [
        ("https://approvals.example.com", "https://approvals.example.com"),
        ("https://approvals.example.com/", "https://approvals.example.com"),
        ("https://approvals.example.com:8443", "https://approvals.example.com:8443"),
        ("https://app.approvals.example.com", "https://app.approvals.example.com"),
    ],
)
def test_constructor_accepts_https_public_origin(public_origin: str, expected: str) -> None:
    server = _make_server(
        rp_id="approvals.example.com",
        host="0.0.0.0",
        public_origin=public_origin,
    )
    assert server.public_origin == expected
    assert server.policy.expected_origins == (expected,)
    assert server.approval_url("abc") == f"{expected}/approve/abc"


def test_allow_insecure_http_permits_plain_http_origin() -> None:
    server = _make_server(
        rp_id="approvals.example.com",
        host="0.0.0.0",
        public_origin="http://approvals.example.com:8080",
        allow_insecure_http=True,
    )
    assert server.public_origin == "http://approvals.example.com:8080"


def test_loopback_http_origin_needs_no_insecure_flag() -> None:
    server = _make_server(host="0.0.0.0", public_origin="http://localhost:9000")
    assert server.public_origin == "http://localhost:9000"


def test_non_loopback_host_requires_explicit_public_origin() -> None:
    with pytest.raises(ValueError, match="public_origin"):
        _make_server(rp_id="approvals.example.com", host="0.0.0.0")


def test_non_loopback_rp_id_without_origin_fails_closed() -> None:
    with pytest.raises(ValueError, match="allow_insecure_http"):
        _make_server(rp_id="approvals.example.com")
    with pytest.raises(ValueError):
        _make_server(rp_id="approvals.example.com", port=8443)
    server = _make_server(rp_id="approvals.example.com", port=8443, allow_insecure_http=True)
    assert server.public_origin == "http://approvals.example.com:8443"
    local = _make_server(rp_id="app.localhost", port=8443)
    assert local.public_origin == "http://app.localhost:8443"


def test_default_public_origin_uses_rp_id_and_configured_port() -> None:
    server = _make_server(port=8443)
    assert server.public_origin == "http://localhost:8443"
    assert server.policy.to_core_dict()["expected_origins"] == ["http://localhost:8443"]
    assert server.policy.require_uv is True


@pytest.mark.parametrize(
    "overrides",
    [
        {"default_ttl_secs": 0},
        {"default_ttl_secs": -5},
        {"default_ttl_secs": True},
        {"default_ttl_secs": "300"},
        {"max_ttl_secs": 0},
        {"default_ttl_secs": 600, "max_ttl_secs": 300},
        {"max_pending_requests": 0},
        {"max_pending_requests": 2.5},
        {"port": -1},
        {"port": 65536},
        {"port": True},
        {"host": ""},
        {"require_uv": "yes"},
        {"allow_insecure_http": 1},
        {"now_fn": 42},
        {"callback_transport": "not-callable"},
        {"callback_timeout_secs": 0},
    ],
)
def test_constructor_rejects_invalid_limits(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        _make_server(**overrides)


def test_approval_request_status_is_restricted() -> None:
    record = ApprovalRequest(
        request_id="r" * 32,
        status="pending",
        payload={"issuer": ISSUER},
        challenge="c",
        action_hash="sha256:00",
        expires_at=NOW + 60,
    )
    for status in ("approved", "rejected", "expired", "pending"):
        record.status = status
        assert record.to_dict()["status"] == status
    with pytest.raises(ValueError):
        record.status = "approved-ish"
    with pytest.raises(ValueError):
        ApprovalRequest(
            request_id="r" * 32,
            status="done",
            payload={},
            challenge="c",
            action_hash="",
            expires_at=NOW,
        )
    assert record.status == "pending"
    assert "callback_url" not in record.to_dict()


# ---------------------------------------------------------------------------
# Python API: request creation, action_hash binding and limits (no sockets)
# ---------------------------------------------------------------------------


def test_create_request_builds_canonical_payload_and_challenge() -> None:
    server = _offline_server()
    record = server.create_request(_request_fields(seq=7, run_id="run-42", aud="billing"))
    assert record.status == "pending"
    assert len(record.request_id) == 32
    assert record.expires_at == NOW + 300
    assert record.created_at == NOW
    assert record.action_hash == compute_action_hash(REFUND_5)
    assert record.payload["action_hash"] == record.action_hash
    assert record.payload["exp"] == record.expires_at
    assert record.payload["issuer"] == ISSUER
    assert record.payload["predicate"] == "human_approved"
    assert record.payload["entity_key"] == "ord-1"
    assert record.payload["seq"] == 7
    assert record.payload["run_id"] == "run-42"
    assert record.payload["aud"] == "billing"
    assert record.payload["status"] == "ok"
    assert record.challenge == compute_webauthn_challenge(record.payload)
    assert record.action_params == REFUND_5
    assert server.pending_count() == 1


def test_create_request_ids_are_unique_and_unguessable() -> None:
    server = _offline_server(max_pending_requests=64)
    ids = {server.create_request(_request_fields()).request_id for _ in range(32)}
    assert len(ids) == 32
    assert all(len(request_id) == 32 for request_id in ids)


def test_create_request_accepts_state_hash_without_action_params() -> None:
    server = _offline_server()
    record = server.create_request(_request_fields(action_params=_OMIT, state_hash="sha256:abc"))
    assert record.action_hash == ""
    assert record.payload["state_hash"] == "sha256:abc"
    assert record.action_params is None


@pytest.mark.parametrize(
    "fields",
    [
        {"issuer": _OMIT},
        {"predicate": _OMIT},
        {"entity_key": _OMIT},
        {"issuer": ""},
        {"issuer": "   "},
        {"issuer": 7},
        {"predicate": None},
        {"entity_key": ["ord-1"]},
        {"action_params": _OMIT},
        {"action_params": ["amount", 500]},
        {"action_params": "amount=500"},
        {"action_hash": 12},
        {"action_hash": ""},
        {"action_hash": "sha256:" + "0" * 64},
        {"state_hash": 5},
        {"tool": 5},
        {"summary": {"text": "x"}},
        {"aud": 5},
        {"run_id": 5},
        {"seq": -1},
        {"seq": True},
        {"seq": "1"},
        {"ttl_secs": 0},
        {"ttl_secs": 3601},
        {"ttl_secs": True},
        {"ttl_secs": "60"},
        {"callback_url": "file:///etc/passwd"},
        {"callback_url": "ftp://agent.example/hook"},
        {"callback_url": "javascript:alert(1)"},
        {"callback_url": "http://"},
        {"callback_url": "https:///no-host"},
        {"callback_url": "https://agent.example/ho ok"},
        {"callback_url": 42},
        {"nonce": "attacker-chosen"},
        {"summary": "x" * 5000},
        {"action_params": _OMIT, "state_hash": "   "},
        {"action_params": _OMIT, "state_hash": ""},
        {"state_hash": "\t"},
        {"issuer": "human-\ud800"},
        {"predicate": "\udfff"},
        {"entity_key": "ord-\udc00"},
        {"summary": "Refund \ud800"},
        {"tool": "\ud83d"},
        {"state_hash": "sha256:\ud800"},
        {"aud": "\ud800"},
        {"run_id": "\ud800"},
        {"action_params": {"memo\ud800": 1}},
        {"action_params": {"memo": "\ud800"}},
        {"action_params": {"nested": [{"deep": "\udbff"}]}},
    ],
)
def test_create_request_rejects_invalid_fields(fields: dict[str, Any]) -> None:
    server = _offline_server()
    with pytest.raises(RemoteApprovalError) as excinfo:
        server.create_request(_request_fields(**fields))
    assert excinfo.value.status == 400
    assert isinstance(excinfo.value, ValueError)
    assert server.pending_count() == 0


def test_create_request_hash_conflict_is_rejected() -> None:
    server = _offline_server()
    with pytest.raises(ValueError, match="action_hash"):
        server.create_request(_request_fields(action_hash=compute_action_hash(REFUND_50K)))


def test_create_request_matching_hash_is_accepted() -> None:
    server = _offline_server()
    record = server.create_request(_request_fields(action_hash=compute_action_hash(REFUND_5)))
    assert record.action_hash == compute_action_hash(REFUND_5)


def test_pending_cap_raises_value_error_and_expired_requests_free_slots() -> None:
    clock = _Clock()
    server = _offline_server(max_pending_requests=2, now_fn=clock)
    first = server.create_request(_request_fields(ttl_secs=30))
    server.create_request(_request_fields(ttl_secs=600))
    with pytest.raises(ValueError) as excinfo:
        server.create_request(_request_fields())
    assert isinstance(excinfo.value, RemoteApprovalError)
    assert excinfo.value.status == 429

    clock.now = NOW + 30
    assert server.get_request(first.request_id).status == "expired"
    assert server.pending_count() == 1
    third = server.create_request(_request_fields())
    assert third.status == "pending"
    with pytest.raises(ValueError):
        server.create_request(_request_fields())


def test_decided_requests_do_not_count_against_pending_cap() -> None:
    server = _offline_server(max_pending_requests=1)
    first = server.create_request(_request_fields())
    server.reject_request(first.request_id, "no")
    second = server.create_request(_request_fields())
    assert server.pending_count() == 1
    assert {r.request_id for r in server.list_requests()} == {first.request_id, second.request_id}


def test_snapshots_are_isolated_from_server_state() -> None:
    server = _offline_server()
    record = server.create_request(_request_fields())
    record.payload["action_hash"] = "tampered"
    assert record.action_params is not None
    record.action_params["amount_cents"] = 5_000_000
    stored = server.get_request(record.request_id)
    assert stored.payload["action_hash"] == compute_action_hash(REFUND_5)
    assert stored.action_params == REFUND_5


def test_get_request_unknown_id_raises_404() -> None:
    server = _offline_server()
    with pytest.raises(RemoteApprovalError) as excinfo:
        server.get_request("does-not-exist-0000000000")
    assert excinfo.value.status == 404


# ---------------------------------------------------------------------------
# Python API: approval and rejection state machine (no sockets)
# ---------------------------------------------------------------------------


def _offline_assertion(server: RemoteApprovalServer, record: ApprovalRequest) -> dict[str, str]:
    return _assertion(APPROVER, challenge=record.challenge, origin=server.public_origin)


def test_python_api_approve_then_replay_conflicts() -> None:
    server = _offline_server()
    record = server.create_request(_request_fields())
    approved = server.approve_request(record.request_id, _offline_assertion(server, record))
    assert approved.status == "approved"
    assert approved.approved_kid == KID
    assert approved.decided_at == NOW
    assert approved.proof_bundle is not None
    envelope = approved.proof_bundle["attestations"][0]
    assert envelope["alg"] == "webauthn-es256"
    assert envelope["kid"] == KID
    assert envelope["payload"] == record.payload
    assert envelope["signature_hex"] == envelope["webauthn"]["signature_hex"]
    assert set(envelope["webauthn"]) == {
        "authenticator_data_hex",
        "client_data_json",
        "signature_hex",
    }

    with pytest.raises(RemoteApprovalError) as excinfo:
        server.approve_request(record.request_id, _offline_assertion(server, record))
    assert excinfo.value.status == 409
    with pytest.raises(RemoteApprovalError) as excinfo:
        server.reject_request(record.request_id)
    assert excinfo.value.status == 409
    assert server.get_request(record.request_id).proof_bundle == approved.proof_bundle


def test_python_api_reject_records_reason_and_blocks_approval() -> None:
    server = _offline_server()
    record = server.create_request(_request_fields())
    rejected = server.reject_request(record.request_id, "  amount looks wrong  ")
    assert rejected.status == "rejected"
    assert rejected.rejection_reason == "amount looks wrong"
    assert rejected.proof_bundle is None
    with pytest.raises(RemoteApprovalError) as excinfo:
        server.approve_request(record.request_id, _offline_assertion(server, record))
    assert excinfo.value.status == 409


def test_python_api_expired_request_cannot_be_decided() -> None:
    clock = _Clock()
    server = _offline_server(now_fn=clock)
    record = server.create_request(_request_fields(ttl_secs=60))
    clock.now = NOW + 59
    assert server.get_request(record.request_id).status == "pending"
    clock.now = NOW + 60
    for decide in (
        lambda: server.approve_request(record.request_id, _offline_assertion(server, record)),
        lambda: server.reject_request(record.request_id),
    ):
        with pytest.raises(RemoteApprovalError) as excinfo:
            decide()
        assert excinfo.value.status == 410
    assert server.get_request(record.request_id).status == "expired"


def test_python_api_concurrent_approve_and_reject_decide_once() -> None:
    server = _offline_server()
    record = server.create_request(_request_fields())
    assertion = _offline_assertion(server, record)
    barrier = threading.Barrier(16)

    def decide(index: int) -> str:
        barrier.wait(timeout=10)
        try:
            if index % 2:
                server.reject_request(record.request_id, f"thread {index}")
            else:
                server.approve_request(record.request_id, assertion)
        except RemoteApprovalError as exc:
            return str(int(exc.status))
        return "ok"

    with ThreadPoolExecutor(max_workers=16) as pool:
        outcomes = list(pool.map(decide, range(16)))
    assert outcomes.count("ok") == 1
    assert outcomes.count("409") == 15
    assert server.get_request(record.request_id).status in {"approved", "rejected"}


@pytest.mark.parametrize("kid", ["arbitrary-unpinned-kid", KID])
def test_issuer_containing_hash_never_uses_bare_issuer_fallback(kid: str) -> None:
    server = _offline_server()
    record = server.create_request(_request_fields(issuer=f"{ISSUER}#{KID}"))
    assertion = _assertion(
        APPROVER,
        challenge=record.challenge,
        origin=server.public_origin,
        kid=kid,
    )
    with pytest.raises(RemoteApprovalError) as excinfo:
        server.approve_request(record.request_id, assertion)
    assert excinfo.value.status == 403
    assert server.get_request(record.request_id).status == "pending"


def test_python_api_rejects_lone_surrogates_before_mutating_state() -> None:
    server = _offline_server()
    record = server.create_request(_request_fields())
    with pytest.raises(RemoteApprovalError) as excinfo:
        server.reject_request(record.request_id, "\ud800")
    assert excinfo.value.status == 400
    assertion = dict(_offline_assertion(server, record), kid="passkey-\ud800")
    with pytest.raises(RemoteApprovalError) as excinfo:
        server.approve_request(record.request_id, assertion)
    assert excinfo.value.status == 400
    assert server.get_request(record.request_id).status == "pending"
    documents = [item.to_dict() for item in server.list_requests()]
    json.dumps(documents, ensure_ascii=False).encode("utf-8")


def test_python_api_issuer_fallback_key_is_accepted() -> None:
    server = _offline_server(trusted_approvers={ISSUER: APPROVER.sec1_hex})
    record = server.create_request(_request_fields())
    approved = server.approve_request(record.request_id, _offline_assertion(server, record))
    assert approved.status == "approved"
    assert approved.proof_bundle is not None
    assert approved.proof_bundle["attestations"][0]["kid"] == KID


def test_python_api_require_uv_false_accepts_presence_only_assertion() -> None:
    strict = _offline_server()
    relaxed = _offline_server(require_uv=False)
    for server, expected in ((strict, 403), (relaxed, None)):
        record = server.create_request(_request_fields())
        assertion = _assertion(
            APPROVER,
            challenge=record.challenge,
            origin=server.public_origin,
            flags=0x01,
        )
        if expected is None:
            assert server.approve_request(record.request_id, assertion).status == "approved"
        else:
            with pytest.raises(RemoteApprovalError) as excinfo:
                server.approve_request(record.request_id, assertion)
            assert excinfo.value.status == expected


def test_callback_transport_receives_signed_approved_event() -> None:
    calls: list[tuple[str, bytes, dict[str, str], float]] = []

    def transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> int:
        calls.append((url, body, headers, timeout))
        return 204

    server = _offline_server(callback_transport=transport, callback_timeout_secs=2.5)
    record = server.create_request(_request_fields(callback_url="https://agent.example/hook?t=1"))
    approved = server.approve_request(record.request_id, _offline_assertion(server, record))

    assert len(calls) == 1
    url, body, headers, timeout = calls[0]
    assert url == "https://agent.example/hook?t=1"
    assert timeout == 2.5
    assert json.loads(body) == {
        "event": "approval.approved",
        "request_id": record.request_id,
        "status": "approved",
        "proof_bundle": approved.proof_bundle,
    }
    assert headers["Content-Type"] == "application/json"
    assert headers["X-Qadar-Event"] == "approval.approved"
    expected_mac = hmac.new(TOKEN.encode("ascii"), body, hashlib.sha256).hexdigest()
    assert headers["X-Qadar-Signature"] == f"sha256={expected_mac}"
    assert approved.callback_status == {"delivered": True, "status_code": 204, "error": None}


def test_callback_transport_receives_rejected_event() -> None:
    calls: list[bytes] = []

    def transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> int:
        calls.append(body)
        return 200

    server = _offline_server(callback_transport=transport)
    record = server.create_request(_request_fields(callback_url="http://agent.internal/hook"))
    rejected = server.reject_request(record.request_id, "suspicious")
    assert [json.loads(body) for body in calls] == [
        {
            "event": "approval.rejected",
            "request_id": record.request_id,
            "status": "rejected",
            "reason": "suspicious",
        },
    ]
    assert rejected.callback_status == {"delivered": True, "status_code": 200, "error": None}


def test_failing_callback_transport_never_rolls_back_decision() -> None:
    def broken_transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> int:
        raise OSError("connection refused")

    server = _offline_server(callback_transport=broken_transport)
    record = server.create_request(_request_fields(callback_url="https://agent.example/hook"))
    approved = server.approve_request(record.request_id, _offline_assertion(server, record))
    assert approved.status == "approved"
    assert approved.proof_bundle is not None
    assert approved.callback_status is not None
    assert approved.callback_status["delivered"] is False
    assert approved.callback_status["status_code"] is None
    assert "OSError" in approved.callback_status["error"]
    assert server.get_request(record.request_id).status == "approved"


@pytest.mark.parametrize("status_code", [199, 301, 302, 400, 500])
def test_non_2xx_callback_is_recorded_as_undelivered(status_code: int) -> None:
    server = _offline_server(callback_transport=lambda *_: status_code)
    record = server.create_request(_request_fields(callback_url="https://agent.example/hook"))
    rejected = server.reject_request(record.request_id)
    assert rejected.status == "rejected"
    assert rejected.callback_status is not None
    assert rejected.callback_status["delivered"] is False
    assert rejected.callback_status["status_code"] == status_code


def test_default_callback_transport_is_the_shared_no_redirect_transport() -> None:
    server = _make_server()
    assert server._callback_transport is _default_http_transport


# ---------------------------------------------------------------------------
# HTTP: health, authentication and routing
# ---------------------------------------------------------------------------


def test_healthz_is_unauthenticated_and_counts_pending_requests() -> None:
    clock = _Clock()
    with _running(now_fn=clock) as server:
        assert server.port > 0
        assert server.public_origin == f"http://localhost:{server.port}"
        status, headers, data = _http(server, "GET", "/healthz", auth=None)
        assert status == 200
        assert headers["content-type"].startswith("application/json")
        assert json.loads(data) == {"status": "ok", "pending": 0}

        _create(server, ttl_secs=10)
        _create(server)
        assert json.loads(_http(server, "GET", "/healthz", auth=None)[2])["pending"] == 2
        clock.now = NOW + 10
        assert json.loads(_http(server, "GET", "/healthz", auth=None)[2])["pending"] == 1


_BAD_AUTH_HEADERS = [
    None,
    "",
    "Bearer",
    "Bearer wrong-token",
    "Basic " + base64.b64encode(f"user:{TOKEN}".encode()).decode("ascii"),
    TOKEN,
    f"Bearer {TOKEN[:-1]}",
    f"Bearer {TOKEN}x",
    f"Token {TOKEN}",
]


@pytest.mark.parametrize("auth", _BAD_AUTH_HEADERS)
@pytest.mark.parametrize("endpoint", ["create", "get", "list"])
def test_bearer_endpoints_reject_missing_or_wrong_token(auth: str | None, endpoint: str) -> None:
    with _running() as server:
        created = _create(server)
        if endpoint == "create":
            result = _http(server, "POST", "/api/requests", json_body=_request_fields(), auth=auth)
        elif endpoint == "get":
            result = _http(server, "GET", f"/api/requests/{created['request_id']}", auth=auth)
        else:
            result = _http(server, "GET", "/api/requests", auth=auth)
        status, headers, data = result
        assert status == 401
        assert headers["www-authenticate"].startswith("Bearer")
        assert TOKEN not in data.decode("utf-8")
        assert json.loads(_http(server, "GET", "/healthz", auth=None)[2])["pending"] == 1


@pytest.mark.parametrize("auth", [f"bearer {TOKEN}", f"Bearer   {TOKEN}", f"BEARER {TOKEN}"])
def test_bearer_scheme_is_case_insensitive(auth: str) -> None:
    with _running() as server:
        body = _request_fields()
        status, _, _ = _http(server, "POST", "/api/requests", json_body=body, auth=auth)
        assert status == 201


def test_unknown_paths_and_ids_return_404_json() -> None:
    unknown = "/api/requests/unknown-request-id-000000"
    assertion = _assertion(APPROVER, challenge="x", origin="y")
    with _running() as server:
        for method, path, body in (
            ("GET", "/", _OMIT),
            ("GET", unknown, _OMIT),
            ("GET", "/approve/unknown-request-id-000000", _OMIT),
            ("POST", f"{unknown}/approve", assertion),
            ("POST", f"{unknown}/reject", {"reason": "unknown"}),
            ("POST", f"{unknown}/cancel", {}),
            ("GET", "/approve/../etc/passwd", _OMIT),
        ):
            status, headers, data = _http(server, method, path, json_body=body)
            assert status == 404, (method, path)
            assert headers["content-type"].startswith("application/json")
            assert "error" in json.loads(data)


def test_list_requests_returns_status_documents() -> None:
    with _running() as server:
        first = _create(server)
        second = _create(server, summary="second")
        status, _, data = _http(server, "GET", "/api/requests")
        assert status == 200
        listed = json.loads(data)["requests"]
        assert [item["request_id"] for item in listed] == [
            first["request_id"],
            second["request_id"],
        ]


# ---------------------------------------------------------------------------
# HTTP: request creation
# ---------------------------------------------------------------------------


def test_create_returns_201_with_contract_fields() -> None:
    with _running() as server:
        status, headers, data = _http(
            server,
            "POST",
            "/api/requests",
            json_body=_request_fields(),
        )
        assert status == 201
        assert headers["content-type"].startswith("application/json")
        assert headers["cache-control"] == "no-store"
        created = json.loads(data)
        assert set(created) == {
            "request_id",
            "status",
            "approval_url",
            "challenge",
            "action_hash",
            "expires_at",
            "payload",
        }
        assert created["status"] == "pending"
        expected_url = f"http://localhost:{server.port}/approve/{created['request_id']}"
        assert created["approval_url"] == expected_url
        assert created["action_hash"] == compute_action_hash(REFUND_5)
        assert created["challenge"] == compute_webauthn_challenge(created["payload"])
        assert created["expires_at"] == NOW + 300
        assert created["payload"]["exp"] == created["expires_at"]


def test_get_request_returns_full_status_document() -> None:
    with _running() as server:
        created = _create(server)
        document = _get_status(server, created["request_id"])
        assert document["request_id"] == created["request_id"]
        assert document["status"] == "pending"
        assert document["challenge"] == created["challenge"]
        assert document["action_hash"] == created["action_hash"]
        assert document["expires_at"] == created["expires_at"]
        assert document["payload"] == created["payload"]
        assert document["action_params"] == REFUND_5
        assert document["summary"] == "Refund $5.00 for order ord-1"
        assert document["proof_bundle"] is None
        assert document["rejection_reason"] is None
        assert document["callback_status"] is None


def test_create_auto_computes_canonical_action_hash_over_http() -> None:
    reordered = {"order_id": "ord-1", "currency": "USD", "amount_cents": 500}
    with _running() as server:
        created = _create(server, action_params=reordered)
        assert created["action_hash"] == compute_action_hash(REFUND_5)
        assert created["payload"]["action_hash"] == compute_action_hash(REFUND_5)


def test_create_rejects_conflicting_action_hash_over_http() -> None:
    with _running() as server:
        body = _request_fields(action_hash=compute_action_hash(REFUND_50K))
        status, _, data = _http(server, "POST", "/api/requests", json_body=body)
        assert status == 400
        assert "action_hash" in json.loads(data)["error"]
        assert json.loads(_http(server, "GET", "/healthz", auth=None)[2])["pending"] == 0


@pytest.mark.parametrize(
    "fields",
    [
        {"callback_url": "file:///etc/passwd"},
        {"callback_url": "ftp://agent.example/hook"},
        {"callback_url": "gopher://agent.example/hook"},
        {"ttl_secs": 0},
        {"ttl_secs": 3601},
        {"ttl_secs": -1},
        {"action_params": _OMIT},
        {"issuer": _OMIT},
        {"action_params": _OMIT, "state_hash": "   "},
    ],
)
def test_create_rejects_bad_callback_ttl_and_fields_over_http(fields: dict[str, Any]) -> None:
    with _running() as server:
        body = _request_fields(**fields)
        status, _, data = _http(server, "POST", "/api/requests", json_body=body)
        assert status == 400
        assert "error" in json.loads(data)


@pytest.mark.parametrize(
    "raw_body",
    [
        b"{not json",
        b"[1, 2, 3]",
        b'"just a string"',
        b'{"issuer": "x", "issuer": "y", "predicate": "p", "entity_key": "e", "state_hash": "s"}',
        b'{"issuer": "i", "predicate": "p", "entity_key": "e", "state_hash": NaN}',
        b"\xff\xfe\xfd",
        b"",
        b"[" * 100_000,
    ],
    ids=["broken", "array", "string", "duplicate-key", "nan", "not-utf8", "empty", "deep-nesting"],
)
def test_create_rejects_malformed_json_bodies(raw_body: bytes) -> None:
    with _running() as server:
        status, _, data = _http(server, "POST", "/api/requests", body=raw_body)
        assert status == 400
        assert "error" in json.loads(data)


def test_create_rejects_body_over_one_mebibyte_with_413() -> None:
    with _running() as server:
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
        try:
            conn.putrequest("POST", "/api/requests")
            conn.putheader("Authorization", AUTH)
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(1_048_577))
            conn.endheaders()
            response = conn.getresponse()
            assert response.status == 413
            assert "error" in json.loads(response.read())
        finally:
            conn.close()
        # A body of exactly 1 MiB is still accepted.
        padded = json.dumps(_request_fields(summary="x")).encode("utf-8")
        padded += b" " * (1_048_576 - len(padded))
        status, _, _ = _http(server, "POST", "/api/requests", body=padded)
        assert status == 201


def _raw_post(
    server: RemoteApprovalServer,
    path: str,
    headers: list[tuple[str, str]],
) -> tuple[int, dict[str, str], bytes]:
    """Send a POST head with hand-written framing headers and no body, then half-close."""
    lines = [f"POST {path} HTTP/1.1", "Host: 127.0.0.1"]
    lines.extend(f"{name}: {value}" for name, value in headers)
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    try:
        conn.connect()
        sock = conn.sock
        assert sock is not None
        sock.sendall(request)
        sock.shutdown(socket.SHUT_WR)
        response = http.client.HTTPResponse(sock)
        response.begin()
        data = response.read()
        response_headers = {name.lower(): value for name, value in response.getheaders()}
        return response.status, response_headers, data
    finally:
        conn.close()


@pytest.mark.parametrize("auth", [None, "Bearer wrong-token"])
def test_unauthenticated_oversized_create_gets_401_before_body_is_read(auth: str | None) -> None:
    headers = [("Content-Type", "application/json"), ("Content-Length", "2097152")]
    if auth is not None:
        headers.append(("Authorization", auth))
    with _running() as server:
        status, response_headers, data = _raw_post(server, "/api/requests", headers)
        assert status == 401
        assert response_headers["www-authenticate"].startswith("Bearer")
        assert "error" in json.loads(data)


@pytest.mark.parametrize(
    "framing",
    [
        [("Content-Length", "10"), ("Content-Length", "20")],
        [("Content-Length", "+10")],
        [("Content-Length", "1_0")],
        [("Content-Length", "-1")],
        [("Content-Length", "0x10")],
        [("Transfer-Encoding", "chunked")],
        [("Transfer-Encoding", "chunked"), ("Content-Length", "5")],
    ],
    ids=["duplicate", "plus", "underscore", "negative", "hex", "chunked", "chunked-and-length"],
)
@pytest.mark.parametrize("route", ["create", "reject"])
def test_ambiguous_body_framing_fails_closed(framing: list[tuple[str, str]], route: str) -> None:
    with _running() as server:
        created = _create(server)
        if route == "create":
            path = "/api/requests"
            headers = [("Authorization", AUTH), *framing]
        else:
            path = f"/api/requests/{created['request_id']}/reject"
            headers = list(framing)
        status, _, data = _raw_post(server, path, headers)
        assert status == 400, data
        assert _get_status(server, created["request_id"])["status"] == "pending"
        assert json.loads(_http(server, "GET", "/healthz", auth=None)[2])["pending"] == 1


@pytest.mark.parametrize("action", ["approve", "reject"])
def test_truncated_body_never_commits_a_decision(action: str) -> None:
    with _running() as server:
        created = _create(server)
        path = f"/api/requests/{created['request_id']}/{action}"
        status, _, data = _raw_post(server, path, [("Content-Length", "50")])
        assert status == 400, data
        assert "shorter" in json.loads(data)["error"]
        assert _get_status(server, created["request_id"])["status"] == "pending"


def test_lone_surrogates_are_rejected_over_http_without_poisoning_state() -> None:
    with _running() as server:
        created = _create(server)
        request_path = f"/api/requests/{created['request_id']}"

        for field in ("summary", "tool", "issuer"):
            body = _request_fields(**{field: "x\ud800"})
            status, _, data = _http(server, "POST", "/api/requests", json_body=body)
            assert status == 400, (field, data)

        raw_reason = b'{"reason": "\\ud800"}'
        status, _, _ = _http(server, "POST", f"{request_path}/reject", body=raw_reason, auth=None)
        assert status == 400

        assertion = dict(_valid_assertion(server, created), kid="\udc00")
        status, _ = _post_decision(server, created["request_id"], "approve", assertion)
        assert status == 400

        assert _get_status(server, created["request_id"])["status"] == "pending"
        status, _, data = _http(server, "GET", "/api/requests")
        assert status == 200
        assert len(json.loads(data)["requests"]) == 1
        page_path = f"/approve/{created['request_id']}"
        assert _http(server, "GET", page_path, auth=None)[0] == 200
        assert _approve(server, created)[0] == 200


def test_create_enforces_pending_cap_with_429() -> None:
    with _running(max_pending_requests=2) as server:
        _create(server)
        _create(server)
        status, _, data = _http(server, "POST", "/api/requests", json_body=_request_fields())
        assert status == 429
        assert "limit" in json.loads(data)["error"]


def test_get_transitions_expired_requests() -> None:
    clock = _Clock()
    with _running(now_fn=clock) as server:
        created = _create(server, ttl_secs=120)
        clock.now = NOW + 119
        assert _get_status(server, created["request_id"])["status"] == "pending"
        clock.now = NOW + 120
        assert _get_status(server, created["request_id"])["status"] == "expired"


# ---------------------------------------------------------------------------
# HTTP: approval page, security headers and XSS defense
# ---------------------------------------------------------------------------


def test_approval_page_sets_strict_security_headers() -> None:
    with _running() as server:
        created = _create(server)
        status, headers, data = _http(server, "GET", f"/approve/{created['request_id']}", auth=None)
        page = data.decode("utf-8")
        assert status == 200
        assert headers["content-type"] == "text/html; charset=utf-8"
        assert headers["x-frame-options"] == "DENY"
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["referrer-policy"] == "no-referrer"
        assert headers["cache-control"] == "no-store"
        csp = headers["content-security-policy"]
        assert "default-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp
        assert "connect-src 'self'" in csp
        nonce = csp.split("script-src 'nonce-", 1)[1].split("'", 1)[0]
        assert f'<script nonce="{nonce}">' in page
        assert f'<style nonce="{nonce}">' in page
        assert "unsafe-inline" not in csp


def test_approval_page_shows_human_readable_refund_parameters() -> None:
    with _running() as server:
        created = _create(server, state_hash="sha256:state-abc")
        status, _, data = _http(server, "GET", f"/approve/{created['request_id']}", auth=None)
        page = data.decode("utf-8")
        assert status == 200
        for text in ("amount_cents", "500", "currency", "USD", "order_id", "ord-1"):
            assert f">{text}<" in page
        assert created["action_hash"] in page
        assert "sha256:state-abc" in page
        assert str(created["expires_at"]) in page
        assert "2025-12-06T05:51:40+00:00" in page
        assert "Refund $5.00 for order ord-1" in page
        assert "billing.refund" in page
        assert "navigator.credentials.get" in page
        assert '"/approve"' in page
        assert '"/reject"' in page
        assert f'data-challenge="{created["challenge"]}"' in page
        assert 'data-rp-id="localhost"' in page
        assert f'value="{KID}"' in page


def test_approval_page_loads_no_external_resources() -> None:
    with _running() as server:
        created = _create(server)
        page = _http(server, "GET", f"/approve/{created['request_id']}", auth=None)[2].decode()
        assert "http://" not in page
        assert "https://" not in page
        assert "<link" not in page
        assert " src=" not in page
        assert "@import" not in page


_XSS_PAYLOADS = ["<script>alert(1)</script>", '"><img src=x onerror=alert(1)>']


@pytest.mark.parametrize("payload", _XSS_PAYLOADS, ids=["script-tag", "attribute-breakout"])
@pytest.mark.parametrize(
    "field",
    [
        "summary",
        "tool",
        "issuer",
        "predicate",
        "entity_key",
        "state_hash",
        "aud",
        "action_hash",
        "action_param_key",
        "action_param_value",
    ],
)
def test_approval_page_escapes_every_caller_supplied_field(field: str, payload: str) -> None:
    if field == "action_hash":
        fields: dict[str, Any] = {"action_params": _OMIT, "action_hash": payload}
    elif field == "action_param_key":
        fields = {"action_params": {payload: 1, "currency": "USD"}}
    elif field == "action_param_value":
        fields = {"action_params": {"memo": payload, "amount_cents": 500}}
    else:
        fields = {field: payload}
    with _running() as server:
        created = _create(server, **fields)
        status, _, data = _http(server, "GET", f"/approve/{created['request_id']}", auth=None)
        page = data.decode("utf-8")
        assert status == 200
        assert payload not in page
        assert html.escape(payload, quote=True) in page
        assert "<script>alert" not in page
        assert "<img" not in page


def test_approval_page_unknown_id_is_404_and_expired_is_410() -> None:
    clock = _Clock()
    with _running(now_fn=clock) as server:
        created = _create(server, ttl_secs=60)
        assert _http(server, "GET", "/approve/unknown-request-id-000000", auth=None)[0] == 404
        assert _http(server, "GET", f"/approve/{created['request_id']}", auth=None)[0] == 200
        clock.now = NOW + 60
        status, _, data = _http(server, "GET", f"/approve/{created['request_id']}", auth=None)
        assert status == 410
        assert "expired" in json.loads(data)["error"]


def test_approval_page_for_decided_request_shows_status() -> None:
    with _running() as server:
        created = _create(server)
        assert _post_decision(server, created["request_id"], "reject", {})[0] == 200
        status, _, data = _http(server, "GET", f"/approve/{created['request_id']}", auth=None)
        assert status == 200
        assert 'data-status="rejected"' in data.decode("utf-8")


# ---------------------------------------------------------------------------
# HTTP: real P-256 WebAuthn approval end-to-end
# ---------------------------------------------------------------------------


def test_valid_assertion_approves_and_proof_passes_action_guard() -> None:
    with _running() as server:
        created = _create(server)
        status, body = _approve(server, created)
        assert status == 200, body
        assert body["status"] == "approved"
        assert body["request_id"] == created["request_id"]
        bundle = body["proof_bundle"]
        assert set(bundle) == {"attestations"}
        assert len(bundle["attestations"]) == 1
        envelope = bundle["attestations"][0]
        assert envelope["alg"] == "webauthn-es256"
        assert envelope["kid"] == KID
        assert envelope["payload"] == created["payload"]

        document = _get_status(server, created["request_id"])
        assert document["status"] == "approved"
        assert document["proof_bundle"] == bundle
        policy = server.policy

    guard = _refund_guard(policy)
    proof = ProofBundle.from_json(json.dumps(bundle))

    # $5 approved, agent swaps to $50,000: the action_hash no longer matches.
    swapped = guard.verify(
        tool="billing.refund",
        entity_key="ord-1",
        action_hash=compute_action_hash(REFUND_50K),
        proof=proof,
        now_epoch=NOW,
    )
    assert swapped.allowed is False

    allowed = guard.verify(
        tool="billing.refund",
        entity_key="ord-1",
        action_hash=compute_action_hash(REFUND_5),
        proof=proof,
        now_epoch=NOW,
    )
    assert allowed.allowed is True, (allowed.violations, allowed.rejected_attestations)
    assert allowed.accepted_attestation_count == 1

    replayed = guard.verify(
        tool="billing.refund",
        entity_key="ord-1",
        action_hash=compute_action_hash(REFUND_5),
        proof=proof,
        now_epoch=NOW,
    )
    assert replayed.allowed is False


def test_proof_bundle_fails_action_guard_with_wrong_origin_policy() -> None:
    with _running() as server:
        created = _create(server)
        status, body = _approve(server, created)
        assert status == 200
    guard = _refund_guard(
        WebAuthnPolicy(expected_rp_id="localhost", expected_origins=["https://elsewhere.localhost"])
    )
    verdict = guard.verify(
        tool="billing.refund",
        entity_key="ord-1",
        action_hash=compute_action_hash(REFUND_5),
        proof=body["proof_bundle"],
        now_epoch=NOW,
    )
    assert verdict.allowed is False


@pytest.mark.parametrize("der", [True, False], ids=["der", "raw-r-s"])
def test_der_and_raw_signatures_are_both_accepted(der: bool) -> None:
    with _running() as server:
        created = _create(server)
        status, body = _approve(server, created, der=der)
        assert status == 200, body
        signature_hex = body["proof_bundle"]["attestations"][0]["signature_hex"]
        # DER-encoded P-256 signatures are 70-72 bytes; raw r||s is exactly 64 bytes.
        assert (len(signature_hex) == 128) is not der


@pytest.mark.parametrize(
    "overrides",
    [
        {"kid": "unknown-passkey"},
        {"key": OTHER_APPROVER},
        {"challenge": compute_webauthn_challenge({"other": "payload"})},
        {"origin": "http://evil.localhost:8443"},
        {"origin": "https://localhost"},
        {"flags": 0x01},
        {"flags": 0x00},
        {"rp_id": "evil.example"},
        {"cd_type": "webauthn.create"},
        {"tamper_signature": True},
    ],
    ids=[
        "unknown-kid",
        "wrong-key",
        "wrong-challenge",
        "wrong-origin",
        "wrong-scheme",
        "missing-uv",
        "missing-up",
        "wrong-rp-id",
        "wrong-type",
        "bad-signature",
    ],
)
def test_invalid_assertions_fail_closed_with_403(overrides: dict[str, Any]) -> None:
    with _running() as server:
        created = _create(server)
        params = dict(overrides)
        key = params.pop("key", APPROVER)
        tamper = params.pop("tamper_signature", False)
        params.setdefault("challenge", created["challenge"])
        params.setdefault("origin", server.public_origin)
        assertion = _assertion(key, **params)
        if tamper:
            signature = bytearray.fromhex(assertion["signatureHex"])
            signature[-1] ^= 0x01
            assertion["signatureHex"] = signature.hex()
        status, body = _post_decision(server, created["request_id"], "approve", assertion)
        assert status == 403, body
        assert "error" in body
        document = _get_status(server, created["request_id"])
        assert document["status"] == "pending"
        assert document["proof_bundle"] is None
        assert _approve(server, created)[0] == 200


@pytest.mark.parametrize(
    "body",
    [
        {},
        [],
        {"kid": KID},
        {"authenticatorDataHex": "00", "clientDataJSON": "{}", "signatureHex": "00"},
        {"kid": "", "authenticatorDataHex": "00", "clientDataJSON": "{}", "signatureHex": "00"},
        {"kid": KID, "authenticatorDataHex": "zz", "clientDataJSON": "{}", "signatureHex": "00"},
        {"kid": KID, "authenticatorDataHex": "00", "clientDataJSON": 5, "signatureHex": "00"},
        {"kid": KID, "authenticatorDataHex": "00", "clientDataJSON": "{}", "signatureHex": "0"},
        {
            "kid": KID,
            "authenticatorDataHex": "00",
            "clientDataJSON": "{}",
            "signatureHex": "00",
            "extra": 1,
        },
        {"kid": "a#b", "authenticatorDataHex": "00", "clientDataJSON": "{}", "signatureHex": "00"},
    ],
    ids=[
        "empty",
        "array",
        "kid-only",
        "missing-kid",
        "empty-kid",
        "bad-auth-hex",
        "client-data-not-string",
        "odd-signature-hex",
        "unknown-field",
        "kid-with-hash",
    ],
)
def test_malformed_approve_bodies_return_400(body: Any) -> None:
    with _running() as server:
        created = _create(server)
        status, response = _post_decision(server, created["request_id"], "approve", body)
        assert status == 400, response
        assert _get_status(server, created["request_id"])["status"] == "pending"


def test_duplicate_keys_in_approve_body_return_400() -> None:
    with _running() as server:
        created = _create(server)
        assertion = _valid_assertion(server, created)
        raw = json.dumps(assertion)[:-1] + ', "kid": "attacker"}'
        path = f"/api/requests/{created['request_id']}/approve"
        status, _, _ = _http(server, "POST", path, body=raw.encode("utf-8"), auth=None)
        assert status == 400


def test_replayed_approval_returns_409() -> None:
    with _running() as server:
        created = _create(server)
        assertion = _valid_assertion(server, created)
        first = _post_decision(server, created["request_id"], "approve", assertion)
        second = _post_decision(server, created["request_id"], "approve", assertion)
        assert first[0] == 200
        assert second[0] == 409
        stored = _get_status(server, created["request_id"])["proof_bundle"]
        assert stored == first[1]["proof_bundle"]


def test_expired_request_returns_410_for_page_approve_and_reject() -> None:
    clock = _Clock()
    with _running(now_fn=clock) as server:
        created = _create(server, ttl_secs=30)
        assertion = _valid_assertion(server, created)
        clock.now = NOW + 31
        assert _http(server, "GET", f"/approve/{created['request_id']}", auth=None)[0] == 410
        assert _post_decision(server, created["request_id"], "approve", assertion)[0] == 410
        assert _post_decision(server, created["request_id"], "reject", {})[0] == 410
        assert _get_status(server, created["request_id"])["status"] == "expired"


def test_reject_transitions_and_blocks_later_approval() -> None:
    with _running() as server:
        created = _create(server)
        status, body = _post_decision(server, created["request_id"], "reject", {"reason": "no"})
        assert status == 200
        assert body["status"] == "rejected"
        assert body["request_id"] == created["request_id"]
        assert _approve(server, created)[0] == 409
        assert _post_decision(server, created["request_id"], "reject", {})[0] == 409
        document = _get_status(server, created["request_id"])
        assert document["status"] == "rejected"
        assert document["rejection_reason"] == "no"
        assert document["proof_bundle"] is None


def test_reject_without_body_is_accepted() -> None:
    with _running() as server:
        created = _create(server)
        path = f"/api/requests/{created['request_id']}/reject"
        status, _, _ = _http(server, "POST", path, auth=None)
        assert status == 200
        assert _get_status(server, created["request_id"])["rejection_reason"] is None


@pytest.mark.parametrize(
    "body",
    [{"reason": 5}, {"reason": "x" * 2001}, {"why": "no"}, ["no"]],
    ids=["non-string", "too-long", "unknown-field", "array"],
)
def test_reject_rejects_malformed_bodies(body: Any) -> None:
    with _running() as server:
        created = _create(server)
        status, _ = _post_decision(server, created["request_id"], "reject", body)
        assert status == 400
        assert _get_status(server, created["request_id"])["status"] == "pending"


def test_concurrent_http_approvals_succeed_exactly_once() -> None:
    workers = 8
    with _running() as server:
        created = _create(server)
        assertion = _valid_assertion(server, created)
        barrier = threading.Barrier(workers)

        def submit(index: int) -> int:
            barrier.wait(timeout=10)
            return _post_decision(server, created["request_id"], "approve", assertion)[0]

        with ThreadPoolExecutor(max_workers=workers) as pool:
            statuses = list(pool.map(submit, range(workers)))

        assert statuses.count(200) == 1
        assert statuses.count(409) == workers - 1
        assert _get_status(server, created["request_id"])["status"] == "approved"


# ---------------------------------------------------------------------------
# HTTP: callback webhook delivery
# ---------------------------------------------------------------------------


def test_http_approval_dispatches_callback_via_injected_transport() -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    def transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> int:
        calls.append((url, json.loads(body)))
        return 202

    with _running(callback_transport=transport) as server:
        created = _create(server, callback_url="https://agent.example/approvals")
        status, body = _approve(server, created)
        assert status == 200
        assert body["callback_status"] == {"delivered": True, "status_code": 202, "error": None}
        assert calls == [
            (
                "https://agent.example/approvals",
                {
                    "event": "approval.approved",
                    "request_id": created["request_id"],
                    "status": "approved",
                    "proof_bundle": body["proof_bundle"],
                },
            ),
        ]
        document = _get_status(server, created["request_id"])
        assert document["callback_status"]["delivered"] is True


def _start_redirect_stub(redirect_status: int, hits: list[str]) -> ThreadingHTTPServer:
    """Loopback webhook stub that answers every POST with a redirect to /stolen."""

    def handle_post(handler: BaseHTTPRequestHandler) -> None:
        length = int(handler.headers.get("Content-Length") or 0)
        handler.rfile.read(length)
        hits.append(f"POST {handler.path}")
        handler.send_response(redirect_status)
        handler.send_header("Location", f"http://{handler.headers['Host']}/stolen")
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    def handle_get(handler: BaseHTTPRequestHandler) -> None:
        hits.append(f"GET {handler.path}")
        handler.send_response(200)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    namespace = {
        "do_POST": handle_post,
        "do_GET": handle_get,
        "log_message": lambda *_args: None,
    }
    handler_class = type("_RedirectStubHandler", (BaseHTTPRequestHandler,), namespace)
    stub = ThreadingHTTPServer(("127.0.0.1", 0), handler_class)
    thread = threading.Thread(target=stub.serve_forever, kwargs={"poll_interval": 0.05})
    thread.daemon = True
    thread.start()
    return stub


def _clear_proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)


@pytest.mark.parametrize("redirect_status", [301, 302])
def test_default_callback_transport_refuses_redirects(
    monkeypatch: pytest.MonkeyPatch,
    redirect_status: int,
) -> None:
    _clear_proxy_env(monkeypatch)
    real_build_opener = urllib.request.build_opener
    built_with: list[Any] = []

    def recording_build_opener(*handlers: Any) -> Any:
        built_with.extend(handlers)
        return real_build_opener(*handlers)

    monkeypatch.setattr(urllib.request, "build_opener", recording_build_opener)
    hits: list[str] = []
    stub = _start_redirect_stub(redirect_status, hits)
    try:
        callback_url = f"http://127.0.0.1:{stub.server_address[1]}/hook"
        with _running() as server:
            created = _create(server, callback_url=callback_url)
            status, body = _approve(server, created)
            assert status == 200
            assert body["status"] == "approved"
            callback_status = body["callback_status"]
            assert callback_status["delivered"] is False
            assert callback_status["status_code"] == redirect_status
            document = _get_status(server, created["request_id"])
            assert document["status"] == "approved"
            assert document["proof_bundle"] == body["proof_bundle"]
    finally:
        stub.shutdown()
        stub.server_close()
    assert hits == ["POST /hook"]
    assert any(isinstance(handler, _NoRedirectHandler) for handler in built_with)


@pytest.mark.parametrize("redirect_status", [301, 302, 303, 307, 308])
def test_shared_transport_returns_redirect_status_without_following(
    monkeypatch: pytest.MonkeyPatch,
    redirect_status: int,
) -> None:
    _clear_proxy_env(monkeypatch)
    hits: list[str] = []
    stub = _start_redirect_stub(redirect_status, hits)
    try:
        url = f"http://127.0.0.1:{stub.server_address[1]}/hook"
        headers = {"Content-Type": "application/json"}
        assert _default_http_transport(url, b"{}", headers, 5.0) == redirect_status
    finally:
        stub.shutdown()
        stub.server_close()
    assert hits == ["POST /hook"]


# ---------------------------------------------------------------------------
# CLI: qadar approval-server --check-config
# ---------------------------------------------------------------------------


def _write_approvers(tmp_path: Path, content: Any) -> str:
    path = tmp_path / "approvers.json"
    text = content if isinstance(content, str) else json.dumps(content)
    path.write_text(text, encoding="utf-8")
    return str(path)


def _check_config(approvers_file: str, *extra: str) -> list[str]:
    return ["approval-server", "--approvers-file", approvers_file, "--check-config", *extra]


def test_cli_check_config_valid_exits_zero_without_leaking_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("QADAR_APPROVAL_API_TOKEN", TOKEN)
    assert cli_main(_check_config(_write_approvers(tmp_path, PINNED))) == 0
    captured = capsys.readouterr()
    assert TOKEN not in captured.out
    assert TOKEN not in captured.err
    summary = json.loads(captured.out)
    assert summary["config_ok"] is True
    assert summary["approvers"] == [f"{ISSUER}#{KID}"]
    assert summary["api_token_env"] == "QADAR_APPROVAL_API_TOKEN"
    assert summary["host"] == "127.0.0.1"
    assert summary["port"] == 8443
    assert summary["rp_id"] == "localhost"
    assert summary["public_origin"] == "http://localhost:8443"
    assert summary["default_ttl_secs"] == 300
    assert summary["max_ttl_secs"] == 3600
    assert summary["max_pending_requests"] == 256


def test_cli_check_config_custom_settings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("MY_APPROVAL_TOKEN", TOKEN)
    argv = _check_config(
        _write_approvers(tmp_path, PINNED),
        "--api-token-env",
        "MY_APPROVAL_TOKEN",
        "--host",
        "0.0.0.0",
        "--port",
        "9443",
        "--rp-id",
        "approvals.example.com",
        "--public-origin",
        "https://approvals.example.com",
        "--default-ttl",
        "120",
        "--max-ttl",
        "900",
        "--max-pending",
        "16",
    )
    assert cli_main(argv) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["public_origin"] == "https://approvals.example.com"
    assert summary["rp_id"] == "approvals.example.com"
    assert summary["max_pending_requests"] == 16
    assert summary["default_ttl_secs"] == 120
    assert summary["max_ttl_secs"] == 900


def test_cli_check_config_accepts_enroll_passkey_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QADAR_APPROVAL_API_TOKEN", TOKEN)
    enrolled = {
        "enrolled": True,
        "issuer": ISSUER,
        "kid": KID,
        "trusted_issuers": dict(PINNED),
        "webauthn_policy": {"expected_rp_id": "localhost"},
    }
    assert cli_main(_check_config(_write_approvers(tmp_path, enrolled))) == 0


def test_cli_insecure_http_origin_needs_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QADAR_APPROVAL_API_TOKEN", TOKEN)
    argv = _check_config(
        _write_approvers(tmp_path, PINNED),
        "--host",
        "0.0.0.0",
        "--rp-id",
        "approvals.example.com",
        "--public-origin",
        "http://approvals.example.com:8080",
    )
    assert cli_main(argv) == 2
    assert cli_main([*argv, "--allow-insecure-http"]) == 0


def test_cli_non_loopback_rp_id_without_origin_needs_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("QADAR_APPROVAL_API_TOKEN", TOKEN)
    argv = _check_config(_write_approvers(tmp_path, PINNED), "--rp-id", "approvals.example.com")
    assert cli_main(argv) == 2
    assert "allow_insecure_http" in capsys.readouterr().err
    assert cli_main([*argv, "--allow-insecure-http"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["public_origin"] == "http://approvals.example.com:8443"


@pytest.mark.parametrize(
    "origin",
    [
        "https://approvals.example.com:0443",
        "https://approvals.example.com:",
        "https://bad..approvals.example.com",
        "https://-bad.approvals.example.com",
        "https://bad_.approvals.example.com",
        "https://.approvals.example.com",
    ],
)
def test_cli_check_config_rejects_origins_the_core_cannot_parse(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    origin: str,
) -> None:
    monkeypatch.setenv("QADAR_APPROVAL_API_TOKEN", TOKEN)
    argv = _check_config(
        _write_approvers(tmp_path, PINNED),
        "--host",
        "0.0.0.0",
        "--rp-id",
        "approvals.example.com",
        "--public-origin",
        origin,
    )
    assert cli_main(argv) == 2


@pytest.mark.parametrize("token_value", [None, "", "   "], ids=["unset", "empty", "blank"])
def test_cli_check_config_requires_token_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    token_value: str | None,
) -> None:
    if token_value is None:
        monkeypatch.delenv("QADAR_APPROVAL_API_TOKEN", raising=False)
    else:
        monkeypatch.setenv("QADAR_APPROVAL_API_TOKEN", token_value)
    assert cli_main(_check_config(_write_approvers(tmp_path, PINNED))) == 2
    assert "QADAR_APPROVAL_API_TOKEN" in capsys.readouterr().err


@pytest.mark.parametrize(
    "content",
    [
        "{not json",
        "[]",
        "{}",
        {"human-approver#passkey-1": "04abcd"},
        {"human-approver#passkey-1": 5},
        '{"human-approver": "' + APPROVER.sec1_hex + '", "human-approver": "04"}',
        "",
    ],
    ids=["broken-json", "array", "empty", "short-hex", "non-string", "duplicate-key", "blank"],
)
def test_cli_check_config_rejects_bad_approvers_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    content: Any,
) -> None:
    monkeypatch.setenv("QADAR_APPROVAL_API_TOKEN", TOKEN)
    assert cli_main(_check_config(_write_approvers(tmp_path, content))) == 2
    assert "qadar: error:" in capsys.readouterr().err


def test_cli_check_config_missing_approvers_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QADAR_APPROVAL_API_TOKEN", TOKEN)
    assert cli_main(_check_config(str(tmp_path / "missing.json"))) == 2


@pytest.mark.parametrize(
    "extra",
    [
        ("--rp-id", "127.0.0.1"),
        ("--rp-id", "::1"),
        ("--rp-id", "Bad Domain"),
        ("--default-ttl", "600", "--max-ttl", "300"),
        ("--max-pending", "0"),
        ("--port", "70000"),
        ("--api-token-env", ""),
    ],
    ids=["ipv4-rp-id", "ipv6-rp-id", "bad-rp-id", "ttl-order", "zero-pending", "port", "env"],
)
def test_cli_check_config_rejects_invalid_settings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra: tuple[str, ...],
) -> None:
    monkeypatch.setenv("QADAR_APPROVAL_API_TOKEN", TOKEN)
    assert cli_main(_check_config(_write_approvers(tmp_path, PINNED), *extra)) == 2


def test_cli_never_accepts_token_as_argument(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QADAR_APPROVAL_API_TOKEN", TOKEN)
    argv = _check_config(_write_approvers(tmp_path, PINNED), "--api-token", TOKEN)
    assert cli_main(argv) == 2
    assert cli_main(["approval-server", "--check-config"]) == 2


def test_cli_existing_subcommands_still_parse(capsys: pytest.CaptureFixture[str]) -> None:
    approve_argv = [
        "approve",
        "--issuer",
        ISSUER,
        "--predicate",
        "human_approved",
        "--entity",
        "ord-1",
        "--action-json",
        json.dumps(REFUND_5),
        "--ttl",
        "0",
    ]
    assert cli_main(approve_argv) == 2
    assert "--ttl" in capsys.readouterr().err
    assert cli_main(["enroll-passkey", "--issuer", ISSUER, "--timeout", "0"]) == 2
    assert "--timeout" in capsys.readouterr().err
    assert cli_main(["--help"]) == 0
    assert "approval-server" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Package exports
# ---------------------------------------------------------------------------


def test_package_reexports_remote_approval_names() -> None:
    assert qadar.ApprovalRequest is remote_approval.ApprovalRequest
    assert qadar.RemoteApprovalServer is remote_approval.RemoteApprovalServer
    assert "ApprovalRequest" in qadar.__all__
    assert "RemoteApprovalServer" in qadar.__all__
    assert "WebAuthnApprovalServer" in qadar.__all__

"""Comprehensive tests for qadar.webauthn (canonical challenge, SPKI extraction, HTTP server)."""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import urllib.error
import urllib.request
from typing import Any

import pytest

from qadar.webauthn import (
    WebAuthnApprovalServer,
    build_approval_payload,
    canonical_payload_bytes,
    compute_webauthn_challenge,
    extract_cose_es256_pubkey_sec1,
)

# NIST P-256 generator point G (valid 65-byte uncompressed SEC1 point: 0x04 || Gx || Gy)
_P256_G_SEC1_HEX = (
    "04"
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)
_P256_SPKI_PREFIX_HEX = "3059301306072a8648ce3d020106082a8648ce3d030107034200"
_VALID_P256_SPKI_DER = bytes.fromhex(_P256_SPKI_PREFIX_HEX + _P256_G_SEC1_HEX)


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _http_request(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str, bytes]:
    req_headers = dict(headers or {})
    if body is not None and "Content-Type" not in req_headers:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.headers.get("Content-Type", ""), err.read()


def _sample_payload(**overrides: Any) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "issuer": "human-touchid",
        "predicate": "human_approved",
        "entity_key": "payments",
        "state_hash": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "run_id": "run-webauthn-1",
        "seq": 3,
        "exp": 1900000000,
        "nonce": "nonce-touchid-001",
        "action_hash": "sha256:action-deadbeef",
    }
    kwargs.update(overrides)
    return build_approval_payload(**kwargs)


# ---------------------------------------------------------------------------
# Canonical payload & challenge tests
# ---------------------------------------------------------------------------


def test_canonical_payload_bytes_matches_spec_vector_byte_for_byte() -> None:
    """Must match docs/SPEC.md §6.2 byte-for-byte regardless of key insertion order."""
    unordered_payload = {
        "status": "ok",
        "state_hash": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "seq": 1,
        "run_id": "run-conformance-1",
        "predicate": "tests_passed",
        "nonce": "n-vector-0001",
        "issuer": "ci-runner",
        "exp": 1900000000,
        "entity_key": "payments",
        "action_hash": "",
    }
    expected = (
        b'{"action_hash":"","entity_key":"payments","exp":1900000000,'
        b'"issuer":"ci-runner","nonce":"n-vector-0001","predicate":"tests_passed",'
        b'"run_id":"run-conformance-1","seq":1,'
        b'"state_hash":"sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",'
        b'"status":"ok"}'
    )
    assert canonical_payload_bytes(unordered_payload) == expected


def test_canonical_payload_bytes_preserves_utf8_and_rejects_nan() -> None:
    payload = _sample_payload(entity_key="paiements-éàü")
    raw = canonical_payload_bytes(payload)
    assert "paiements-éàü".encode() in raw
    assert b"\\u00e9" not in raw

    with pytest.raises(ValueError):
        canonical_payload_bytes({"bad": float("nan")})
    with pytest.raises(TypeError):
        canonical_payload_bytes(["not", "a", "dict"])  # type: ignore[arg-type]


def test_compute_webauthn_challenge_is_deterministic_and_sensitive_to_1_byte_state_hash() -> None:
    p1 = _sample_payload()
    # Same logical fields inserted in reverse order
    p1_reordered = {k: p1[k] for k in reversed(list(p1.keys()))}

    c1 = compute_webauthn_challenge(p1)
    c1_again = compute_webauthn_challenge(p1_reordered)

    assert c1 == c1_again
    assert len(c1) == 43  # SHA-256 (32 bytes) -> 43 unpadded base64url chars
    assert "=" not in c1
    assert "+" not in c1
    assert "/" not in c1

    expected_challenge = _b64url_nopad(hashlib.sha256(canonical_payload_bytes(p1)).digest())
    assert c1 == expected_challenge

    # 1-byte mutation in state_hash must produce a completely different challenge
    mutated_hash = p1["state_hash"][:-1] + ("9" if p1["state_hash"][-1] != "9" else "0")
    p2 = _sample_payload(state_hash=mutated_hash)
    c2 = compute_webauthn_challenge(p2)
    assert c2 != c1


def test_build_approval_payload_10_fields_and_validation() -> None:
    payload = build_approval_payload(
        issuer="human-approver",
        predicate="human_approved",
        entity_key="prod-db",
        state_hash="sha256:abc",
        run_id="run-1",
        seq=5,
        exp=1900000123,
    )
    assert list(payload.keys()) == [
        "action_hash",
        "entity_key",
        "exp",
        "issuer",
        "nonce",
        "predicate",
        "run_id",
        "seq",
        "state_hash",
        "status",
    ]
    assert payload["action_hash"] == ""
    assert payload["status"] == "ok"
    assert isinstance(payload["nonce"], str) and len(payload["nonce"]) == 32

    payload2 = build_approval_payload(
        issuer="human-approver",
        predicate="human_approved",
        entity_key="prod-db",
        state_hash="sha256:abc",
        run_id="run-1",
        seq=5,
        exp=1900000123,
    )
    assert payload2["nonce"] != payload["nonce"]

    with pytest.raises(ValueError):
        build_approval_payload("", "p", "e", "s", "r", 1, 100)
    with pytest.raises(ValueError):
        build_approval_payload("i", "p", "e", "s", "r", -1, 100)
    with pytest.raises(ValueError):
        build_approval_payload("i", "p", "e", "s", "r", True, 100)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        build_approval_payload("i", "p", "e", "s", "r", 1, 100, nonce="   ")


# ---------------------------------------------------------------------------
# SPKI DER -> SEC1 P-256 extraction tests
# ---------------------------------------------------------------------------


def test_extract_cose_es256_pubkey_sec1_valid_spki_unpadded_and_padded() -> None:
    unpadded = _b64url_nopad(_VALID_P256_SPKI_DER)
    padded = base64.urlsafe_b64encode(_VALID_P256_SPKI_DER).decode("ascii")

    extracted_unpadded = extract_cose_es256_pubkey_sec1(unpadded)
    extracted_padded = extract_cose_es256_pubkey_sec1(padded)

    assert extracted_unpadded == _P256_G_SEC1_HEX
    assert extracted_padded == _P256_G_SEC1_HEX
    assert len(extracted_unpadded) == 130
    assert extracted_unpadded.startswith("04")


def test_extract_cose_es256_pubkey_sec1_rejects_malformed_keys() -> None:
    # 1. Truncated SPKI DER
    with pytest.raises(ValueError, match="length"):
        extract_cose_es256_pubkey_sec1(_b64url_nopad(_VALID_P256_SPKI_DER[:-1]))

    # 2. Extra trailing byte
    with pytest.raises(ValueError, match="length"):
        extract_cose_es256_pubkey_sec1(_b64url_nopad(_VALID_P256_SPKI_DER + b"\x00"))

    # 3. Wrong curve OID (mutate last byte of prime256v1 OID 0x07 -> 0x08)
    wrong_oid = bytearray(_VALID_P256_SPKI_DER)
    wrong_oid[22] = 0x08
    with pytest.raises(ValueError, match=r"prefix|OID"):
        extract_cose_es256_pubkey_sec1(_b64url_nopad(bytes(wrong_oid)))

    # 4. Ed25519 SPKI DER (44 bytes, wrong algorithm + length)
    ed25519_spki = bytes.fromhex("302a300506032b6570032100") + b"\xab" * 32
    with pytest.raises(ValueError):
        extract_cose_es256_pubkey_sec1(_b64url_nopad(ed25519_spki))

    # 5. Non-uncompressed SEC1 point tag (0x02 compressed instead of 0x04)
    compressed_tag = bytearray(_VALID_P256_SPKI_DER)
    compressed_tag[26] = 0x02
    with pytest.raises(ValueError, match="uncompressed"):
        extract_cose_es256_pubkey_sec1(_b64url_nopad(bytes(compressed_tag)))

    # 6. Non-zero BIT STRING unused bits byte
    bad_unused_bits = bytearray(_VALID_P256_SPKI_DER)
    bad_unused_bits[25] = 0x01
    with pytest.raises(ValueError, match=r"prefix|OID"):
        extract_cose_es256_pubkey_sec1(_b64url_nopad(bytes(bad_unused_bits)))

    # 7. Invalid base64url / empty / non-string
    for bad_input in ["", "   ", "!!!not-base64!!!", "a"]:
        with pytest.raises(ValueError):
            extract_cose_es256_pubkey_sec1(bad_input)
    with pytest.raises(ValueError):
        extract_cose_es256_pubkey_sec1(12345)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Live WebAuthnApprovalServer HTTP tests
# ---------------------------------------------------------------------------


def test_server_serves_html_ui_and_challenge() -> None:
    payload = _sample_payload()
    expected_challenge = compute_webauthn_challenge(payload)

    with WebAuthnApprovalServer(payload, host="127.0.0.1", port=0) as server:
        assert server.port > 0
        assert server.rp_id == "localhost"
        assert server.url == f"http://localhost:{server.port}"
        base = f"http://127.0.0.1:{server.port}"

        # GET / returns self-contained HTML with WebAuthn registration & assertion JS
        status, content_type, body = _http_request(f"{base}/")
        html_text = body.decode("utf-8")
        assert status == 200
        assert "text/html" in content_type
        assert "navigator.credentials.create" in html_text
        assert "navigator.credentials.get" in html_text
        assert "userVerification" in html_text
        assert "alg: -7" in html_text

        # GET /api/challenge returns exact payload & challenge
        status, content_type, body = _http_request(f"{base}/api/challenge")
        assert status == 200
        assert "application/json" in content_type
        data = json.loads(body.decode("utf-8"))
        assert data == {
            "payload": payload,
            "challenge": expected_challenge,
            "rpId": "localhost",
            "credentialId": None,
        }

        # Unknown endpoint -> 404
        status, _, _ = _http_request(f"{base}/does-not-exist")
        assert status == 404


def test_server_register_endpoint_extracts_sec1_and_rejects_invalid_spki() -> None:
    payload = _sample_payload()
    valid_spki_b64url = _b64url_nopad(_VALID_P256_SPKI_DER)

    with WebAuthnApprovalServer(payload, host="127.0.0.1", port=0) as server:
        base = f"http://127.0.0.1:{server.port}"

        # Invalid SPKI (truncated) -> HTTP 400
        bad_spki = _b64url_nopad(_VALID_P256_SPKI_DER[:-4])
        status, _, body = _http_request(
            f"{base}/api/register",
            method="POST",
            body=json.dumps({"credentialId": "cred-1", "publicKeySpkiB64Url": bad_spki}).encode(
                "utf-8"
            ),
        )
        assert status == 400
        assert "error" in json.loads(body.decode("utf-8"))
        assert server.registered_credential is None

        # Malformed JSON -> HTTP 400
        status, _, _ = _http_request(
            f"{base}/api/register",
            method="POST",
            body=b"{not-valid-json",
        )
        assert status == 400

        # Missing credentialId -> HTTP 400
        status, _, _ = _http_request(
            f"{base}/api/register",
            method="POST",
            body=json.dumps({"publicKeySpkiB64Url": valid_spki_b64url}).encode("utf-8"),
        )
        assert status == 400

        # Valid registration -> HTTP 200 with 04... SEC1 pubkey hex
        status, _, body = _http_request(
            f"{base}/api/register",
            method="POST",
            body=json.dumps(
                {"credentialId": "cred-touchid-42", "publicKeySpkiB64Url": valid_spki_b64url}
            ).encode("utf-8"),
        )
        assert status == 200
        reg_resp = json.loads(body.decode("utf-8"))
        assert reg_resp == {
            "credentialId": "cred-touchid-42",
            "publicKeySec1Hex": _P256_G_SEC1_HEX,
        }
        assert server.credential_id == "cred-touchid-42"
        assert server.registered_credential is not None
        assert server.registered_credential.public_key_sec1_hex == _P256_G_SEC1_HEX

        # Subsequent GET /api/challenge reflects registered credentialId
        status, _, body = _http_request(f"{base}/api/challenge")
        assert status == 200
        assert json.loads(body.decode("utf-8"))["credentialId"] == "cred-touchid-42"


def test_server_approve_rejects_bad_inputs_without_unblocking() -> None:
    payload = _sample_payload()
    expected_challenge = compute_webauthn_challenge(payload)
    auth_data_hex = (hashlib.sha256(b"localhost").digest() + b"\x05\x00\x00\x00\x01").hex()
    sig_hex = ("30440220" + "11" * 32 + "0220" + "22" * 32).lower()

    with WebAuthnApprovalServer(payload, host="127.0.0.1", port=0) as server:
        base = f"http://127.0.0.1:{server.port}"

        bad_requests: list[bytes] = [
            # Malformed JSON
            b"{broken",
            # Non-object JSON
            b"[1,2,3]",
            # Missing required field (kid)
            json.dumps(
                {
                    "authenticatorDataHex": auth_data_hex,
                    "clientDataJSON": json.dumps(
                        {"type": "webauthn.get", "challenge": expected_challenge}
                    ),
                    "signatureHex": sig_hex,
                }
            ).encode("utf-8"),
            # Invalid hex in signatureHex
            json.dumps(
                {
                    "authenticatorDataHex": auth_data_hex,
                    "clientDataJSON": json.dumps(
                        {"type": "webauthn.get", "challenge": expected_challenge}
                    ),
                    "signatureHex": "zzzz-not-hex",
                    "kid": "touchid-1",
                }
            ).encode("utf-8"),
            # Wrong clientDataJSON.type ("webauthn.create")
            json.dumps(
                {
                    "authenticatorDataHex": auth_data_hex,
                    "clientDataJSON": json.dumps(
                        {
                            "type": "webauthn.create",
                            "challenge": expected_challenge,
                            "origin": f"http://localhost:{server.port}",
                        }
                    ),
                    "signatureHex": sig_hex,
                    "kid": "touchid-1",
                }
            ).encode("utf-8"),
            # Mismatched challenge
            json.dumps(
                {
                    "authenticatorDataHex": auth_data_hex,
                    "clientDataJSON": json.dumps(
                        {
                            "type": "webauthn.get",
                            "challenge": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                            "origin": f"http://localhost:{server.port}",
                        }
                    ),
                    "signatureHex": sig_hex,
                    "kid": "touchid-1",
                }
            ).encode("utf-8"),
            # Malformed clientDataJSON string
            json.dumps(
                {
                    "authenticatorDataHex": auth_data_hex,
                    "clientDataJSON": "{not-json",
                    "signatureHex": sig_hex,
                    "kid": "touchid-1",
                }
            ).encode("utf-8"),
        ]

        for bad_body in bad_requests:
            status, _, resp_body = _http_request(
                f"{base}/api/approve",
                method="POST",
                body=bad_body,
            )
            assert status == 400, f"Expected 400, got {status}: {resp_body!r}"
            assert "error" in json.loads(resp_body.decode("utf-8"))

        # None of those invalid requests may unblock wait_for_approval
        assert server.wait_for_approval(timeout=0.05) is None
        assert server.approval_envelope is None


def test_server_approve_unblocks_wait_for_approval_with_webauthn_envelope() -> None:
    payload = _sample_payload()
    expected_challenge = compute_webauthn_challenge(payload)
    auth_data_hex = (hashlib.sha256(b"localhost").digest() + b"\x05\x00\x00\x00\x07").hex()
    sig_hex = ("3045022100" + "aa" * 32 + "0220" + "bb" * 32).lower()

    with WebAuthnApprovalServer(payload, host="127.0.0.1", port=0) as server:
        base = f"http://127.0.0.1:{server.port}"
        # Keep non-canonical whitespace in clientDataJSON to confirm raw bytes are preserved verbatim
        raw_client_data_json = (
            f'{{"type": "webauthn.get", "challenge": "{expected_challenge}", '
            f'"origin": "http://localhost:{server.port}", "crossOrigin": false}}'
        )

        received: list[dict[str, Any] | None] = []

        def _waiter() -> None:
            received.append(server.wait_for_approval(timeout=5.0))

        waiter_thread = threading.Thread(target=_waiter, daemon=True)
        waiter_thread.start()

        status, _, body = _http_request(
            f"{base}/api/approve",
            method="POST",
            body=json.dumps(
                {
                    "authenticatorDataHex": auth_data_hex.upper(),
                    "clientDataJSON": raw_client_data_json,
                    "signatureHex": sig_hex.upper(),
                    "kid": "yubikey-bio-1",
                }
            ).encode("utf-8"),
        )
        assert status == 200
        resp = json.loads(body.decode("utf-8"))
        assert resp["status"] == "approved"

        waiter_thread.join(timeout=5.0)
        assert not waiter_thread.is_alive()
        assert len(received) == 1
        envelope = received[0]
        assert envelope is not None

        expected_envelope = {
            "alg": "webauthn-es256",
            "kid": "yubikey-bio-1",
            "payload": payload,
            "signature_hex": sig_hex,
            "webauthn": {
                "authenticator_data_hex": auth_data_hex,
                "client_data_json": raw_client_data_json,
                "signature_hex": sig_hex,
            },
        }
        assert envelope == expected_envelope
        assert resp["envelope"] == expected_envelope
        assert server.approval_envelope == expected_envelope

        # Second approval attempt must fail closed (HTTP 409) and not overwrite the first envelope
        status2, _, _ = _http_request(
            f"{base}/api/approve",
            method="POST",
            body=json.dumps(
                {
                    "authenticatorDataHex": auth_data_hex,
                    "clientDataJSON": raw_client_data_json,
                    "signatureHex": "cc" * 64,
                    "kid": "attacker-key",
                }
            ).encode("utf-8"),
        )
        assert status2 == 409
        assert server.approval_envelope == expected_envelope

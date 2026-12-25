"""Comprehensive tests for qadar.webauthn (canonical challenge, SPKI extraction, HTTP server)."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import threading
import urllib.error
import urllib.request
from typing import Any

import pytest

from qadar import _native as qadar_core
from qadar.pca import AttestationIssuer, verify_receipt
from qadar.webauthn import (
    WebAuthnApprovalServer,
    WebAuthnPolicy,
    build_approval_payload,
    canonical_payload_bytes,
    compute_webauthn_challenge,
    extract_cose_es256_pubkey_sec1,
    verify_webauthn,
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
            # Duplicate JSON key in clientDataJSON
            json.dumps(
                {
                    "authenticatorDataHex": auth_data_hex,
                    "clientDataJSON": (
                        f'{{"type":"webauthn.get","challenge":"bad",'
                        f'"challenge":"{expected_challenge}",'
                        f'"origin":"http://localhost:{server.port}"}}'
                    ),
                    "signatureHex": sig_hex,
                    "kid": "touchid-1",
                }
            ).encode("utf-8"),
            # Origin port mismatch (:9443 instead of server.port)
            json.dumps(
                {
                    "authenticatorDataHex": auth_data_hex,
                    "clientDataJSON": json.dumps(
                        {
                            "type": "webauthn.get",
                            "challenge": expected_challenge,
                            "origin": "http://localhost:9443",
                        }
                    ),
                    "signatureHex": sig_hex,
                    "kid": "touchid-1",
                }
            ).encode("utf-8"),
            # crossOrigin: true rejected
            json.dumps(
                {
                    "authenticatorDataHex": auth_data_hex,
                    "clientDataJSON": json.dumps(
                        {
                            "type": "webauthn.get",
                            "challenge": expected_challenge,
                            "origin": f"http://localhost:{server.port}",
                            "crossOrigin": True,
                        }
                    ),
                    "signatureHex": sig_hex,
                    "kid": "touchid-1",
                }
            ).encode("utf-8"),
            # Unexpected topOrigin rejected
            json.dumps(
                {
                    "authenticatorDataHex": auth_data_hex,
                    "clientDataJSON": json.dumps(
                        {
                            "type": "webauthn.get",
                            "challenge": expected_challenge,
                            "origin": f"http://localhost:{server.port}",
                            "topOrigin": "https://evil.example",
                        }
                    ),
                    "signatureHex": sig_hex,
                    "kid": "touchid-1",
                }
            ).encode("utf-8"),
            # Wrong rpIdHash in authenticatorData
            json.dumps(
                {
                    "authenticatorDataHex": (
                        hashlib.sha256(b"evil.example").digest() + b"\x05\x00\x00\x00\x01"
                    ).hex(),
                    "clientDataJSON": json.dumps(
                        {
                            "type": "webauthn.get",
                            "challenge": expected_challenge,
                            "origin": f"http://localhost:{server.port}",
                        }
                    ),
                    "signatureHex": sig_hex,
                    "kid": "touchid-1",
                }
            ).encode("utf-8"),
            # Trailing bytes with AT=0 && ED=0
            json.dumps(
                {
                    "authenticatorDataHex": (
                        hashlib.sha256(b"localhost").digest() + b"\x05\x00\x00\x00\x01\xaa"
                    ).hex(),
                    "clientDataJSON": json.dumps(
                        {
                            "type": "webauthn.get",
                            "challenge": expected_challenge,
                            "origin": f"http://localhost:{server.port}",
                        }
                    ),
                    "signatureHex": sig_hex,
                    "kid": "touchid-1",
                }
            ).encode("utf-8"),
            # Missing UV flag (flags = 0x01)
            json.dumps(
                {
                    "authenticatorDataHex": (
                        hashlib.sha256(b"localhost").digest() + b"\x01\x00\x00\x00\x01"
                    ).hex(),
                    "clientDataJSON": json.dumps(
                        {
                            "type": "webauthn.get",
                            "challenge": expected_challenge,
                            "origin": f"http://localhost:{server.port}",
                        }
                    ),
                    "signatureHex": sig_hex,
                    "kid": "touchid-1",
                }
            ).encode("utf-8"),
            # Inconsistent backup flags BS=1 && BE=0 (flags = 0x15)
            json.dumps(
                {
                    "authenticatorDataHex": (
                        hashlib.sha256(b"localhost").digest() + b"\x15\x00\x00\x00\x01"
                    ).hex(),
                    "clientDataJSON": json.dumps(
                        {
                            "type": "webauthn.get",
                            "challenge": expected_challenge,
                            "origin": f"http://localhost:{server.port}",
                        }
                    ),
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


# ---------------------------------------------------------------------------
# W3C WebAuthn Level 3 (§7.2) policy + Rust core negative & positive tests
# ---------------------------------------------------------------------------


def _node_p256_keygen() -> tuple[str, str]:
    script = (
        "const crypto = require('node:crypto');"
        "const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });"
        "const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });"
        "const spkiB64Url = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');"
        "process.stdout.write(JSON.stringify({ privPem, spkiB64Url }));"
    )
    proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    data = json.loads(proc.stdout)
    return str(data["privPem"]), extract_cose_es256_pubkey_sec1(str(data["spkiB64Url"]))


def _node_p256_sign_assertion(
    *,
    private_key_pem: str,
    rp_id: str,
    client_data_json: str,
    flags: int = 0x05,
    sign_count: int = 1,
    trailing_hex: str = "",
) -> dict[str, str]:
    script = (
        "const crypto = require('node:crypto');"
        "const cfg = JSON.parse(process.argv[1]);"
        "const rpIdHash = crypto.createHash('sha256').update(cfg.rpId, 'utf8').digest();"
        "const sc = Buffer.alloc(4); sc.writeUInt32BE(cfg.signCount, 0);"
        "const trailing = cfg.trailingHex ? Buffer.from(cfg.trailingHex, 'hex') : Buffer.alloc(0);"
        "const authData = Buffer.concat([rpIdHash, Buffer.from([cfg.flags]), sc, trailing]);"
        "const cdHash = crypto.createHash('sha256').update(cfg.clientDataJSON, 'utf8').digest();"
        "const sig = crypto.sign('sha256', Buffer.concat([authData, cdHash]), cfg.privateKeyPem);"
        "process.stdout.write(JSON.stringify({"
        "  authenticator_data_hex: authData.toString('hex'),"
        "  client_data_json: cfg.clientDataJSON,"
        "  signature_hex: sig.toString('hex')"
        "}));"
    )
    cfg = json.dumps(
        {
            "privateKeyPem": private_key_pem,
            "rpId": rp_id,
            "clientDataJSON": client_data_json,
            "flags": flags,
            "signCount": sign_count,
            "trailingHex": trailing_hex,
        }
    )
    proc = subprocess.run(["node", "-e", script, cfg], capture_output=True, text=True, check=True)
    return dict(json.loads(proc.stdout))


def test_webauthn_policy_validation_and_serialization() -> None:
    pol = WebAuthnPolicy(
        expected_rp_id="crab.example",
        expected_origin="https://crab.example",
        allow_subdomains=True,
        stored_sign_count=5,
        expected_backup_eligible=True,
    )
    assert pol.to_core_dict() == {
        "expected_rp_id": "crab.example",
        "expected_origins": ["https://crab.example"],
        "allow_subdomains": True,
        "require_uv": True,
        "allow_cross_origin": False,
        "expected_top_origins": [],
        "stored_sign_count": 5,
        "expected_backup_eligible": True,
    }

    with pytest.raises(ValueError):
        WebAuthnPolicy(expected_rp_id="", expected_origin="https://crab.example")
    with pytest.raises(ValueError):
        WebAuthnPolicy(expected_rp_id="crab.example")
    with pytest.raises(ValueError):
        WebAuthnPolicy(
            expected_rp_id="crab.example",
            expected_origin="https://crab.example",
            allow_cross_origin=True,
        )
    with pytest.raises(ValueError):
        WebAuthnPolicy(
            expected_rp_id="crab.example",
            expected_origin="https://crab.example",
            stored_sign_count=-1,
        )


def test_verify_webauthn_l3_negatives_and_positives() -> None:
    priv_pem, pub_sec1 = _node_p256_keygen()
    challenge = compute_webauthn_challenge(_sample_payload())
    policy = WebAuthnPolicy(expected_rp_id="crab.example", expected_origin="https://crab.example")

    # Happy path with non-canonical whitespace & unknown browser extension field.
    raw_cd = (
        f'{{"type" : "webauthn.get", "challenge" : "{challenge}", '
        '"origin" : "https://crab.example", "other_keys_can_be_added_here": {"ext": 1}}'
    )
    good = _node_p256_sign_assertion(
        private_key_pem=priv_pem,
        rp_id="crab.example",
        client_data_json=raw_cd,
        flags=0x05,
        sign_count=1,
    )
    assert verify_webauthn(good, pub_sec1, challenge, policy) == (True, None)

    # 1. Wrong rpIdHash
    bad_rpid = _node_p256_sign_assertion(
        private_key_pem=priv_pem,
        rp_id="evil.example",
        client_data_json=raw_cd,
    )
    ok, err = verify_webauthn(bad_rpid, pub_sec1, challenge, policy)
    assert ok is False and err is not None and "rpIdHash" in err

    # 2. Wrong origin port :9443
    bad_port = _node_p256_sign_assertion(
        private_key_pem=priv_pem,
        rp_id="crab.example",
        client_data_json=json.dumps(
            {
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": "https://crab.example:9443",
            }
        ),
    )
    assert verify_webauthn(bad_port, pub_sec1, challenge, policy)[0] is False

    # 3. Wrong scheme http://
    bad_scheme = _node_p256_sign_assertion(
        private_key_pem=priv_pem,
        rp_id="crab.example",
        client_data_json=json.dumps(
            {
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": "http://crab.example",
            }
        ),
    )
    assert verify_webauthn(bad_scheme, pub_sec1, challenge, policy)[0] is False

    # 4. Subdomain suffix spoof hermit-crab.example rejected even with allow_subdomains=True
    sub_policy = WebAuthnPolicy(
        expected_rp_id="crab.example",
        expected_origin="https://crab.example",
        allow_subdomains=True,
    )
    spoof_sub = _node_p256_sign_assertion(
        private_key_pem=priv_pem,
        rp_id="crab.example",
        client_data_json=json.dumps(
            {
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": "https://hermit-crab.example",
            }
        ),
    )
    assert verify_webauthn(spoof_sub, pub_sec1, challenge, sub_policy)[0] is False

    # Legitimate subdomain app.crab.example accepted
    good_sub = _node_p256_sign_assertion(
        private_key_pem=priv_pem,
        rp_id="crab.example",
        client_data_json=json.dumps(
            {
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": "https://app.crab.example",
            }
        ),
    )
    assert verify_webauthn(good_sub, pub_sec1, challenge, sub_policy) == (True, None)

    # 5. crossOrigin: true & unexpected topOrigin rejected by default
    cross_origin = _node_p256_sign_assertion(
        private_key_pem=priv_pem,
        rp_id="crab.example",
        client_data_json=json.dumps(
            {
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": "https://crab.example",
                "crossOrigin": True,
                "topOrigin": "https://embedder.example",
            }
        ),
    )
    assert verify_webauthn(cross_origin, pub_sec1, challenge, policy)[0] is False
    allow_cross = WebAuthnPolicy(
        expected_rp_id="crab.example",
        expected_origin="https://crab.example",
        allow_cross_origin=True,
        expected_top_origins=["https://embedder.example"],
    )
    assert verify_webauthn(cross_origin, pub_sec1, challenge, allow_cross) == (True, None)

    # 6. Duplicate key in clientDataJSON rejected
    dup_key = _node_p256_sign_assertion(
        private_key_pem=priv_pem,
        rp_id="crab.example",
        client_data_json=(
            f'{{"type":"webauthn.get","challenge":"bad","challenge":"{challenge}",'
            '"origin":"https://crab.example"}'
        ),
    )
    assert verify_webauthn(dup_key, pub_sec1, challenge, policy)[0] is False

    # 7. flags = 0x00 and BS=1 && BE=0 rejected
    no_flags = _node_p256_sign_assertion(
        private_key_pem=priv_pem,
        rp_id="crab.example",
        client_data_json=raw_cd,
        flags=0x00,
    )
    assert verify_webauthn(no_flags, pub_sec1, challenge, policy)[0] is False

    bs_no_be = _node_p256_sign_assertion(
        private_key_pem=priv_pem,
        rp_id="crab.example",
        client_data_json=raw_cd,
        flags=0x15,  # UP | UV | BS (BE=0)
    )
    ok, err = verify_webauthn(bs_no_be, pub_sec1, challenge, policy)
    assert ok is False and err is not None and "backup" in err.lower()

    # 8. signCount: stored=5, received=0 rejected (|| guard); 0, 0 accepted
    sc0 = _node_p256_sign_assertion(
        private_key_pem=priv_pem,
        rp_id="crab.example",
        client_data_json=raw_cd,
        sign_count=0,
    )
    sc0_policy = WebAuthnPolicy(
        expected_rp_id="crab.example",
        expected_origin="https://crab.example",
        stored_sign_count=0,
    )
    assert verify_webauthn(sc0, pub_sec1, challenge, sc0_policy) == (True, None)

    sc5_policy = WebAuthnPolicy(
        expected_rp_id="crab.example",
        expected_origin="https://crab.example",
        stored_sign_count=5,
    )
    ok, err = verify_webauthn(sc0, pub_sec1, challenge, sc5_policy)
    assert ok is False and err is not None and "signCount" in err

    # 9. 1-bit signature flip rejected
    flipped = dict(good)
    sig_bytes = bytearray.fromhex(flipped["signature_hex"])
    sig_bytes[-1] ^= 0x01
    flipped["signature_hex"] = sig_bytes.hex()
    assert verify_webauthn(flipped, pub_sec1, challenge, policy)[0] is False

    # 10. Forged signature + regressing signCount (0 <= 5) MUST fail on signature
    #     first (W3C WebAuthn L3 §7.2 step 20 before step 21 — no stored_sign_count oracle).
    forged_sc0 = dict(sc0)
    sc0_sig = bytearray.fromhex(forged_sc0["signature_hex"])
    sc0_sig[-1] ^= 0x01
    forged_sc0["signature_hex"] = sc0_sig.hex()
    ok, err = verify_webauthn(forged_sc0, pub_sec1, challenge, sc5_policy)
    assert ok is False and err is not None
    assert "signCount" not in err
    assert "signature" in err.lower()

    # 11. Unknown policy fields (e.g. camelCase storedSignCount) fail closed in Rust core.
    bad_raw = json.loads(
        qadar_core.verify_webauthn_json(
            json.dumps(good),
            pub_sec1,
            challenge,
            json.dumps(
                {
                    "expected_rp_id": "crab.example",
                    "expected_origins": ["https://crab.example"],
                    "storedSignCount": 5,
                }
            ),
        )
    )
    assert bad_raw["valid"] is False
    assert "unknown field" in (bad_raw["error"] or "").lower()


def test_weak_ed25519_small_order_pubkeys_rejected_in_python_bindings() -> None:
    issuer = AttestationIssuer.generate("ci-runner")
    att = issuer.attest(
        predicate="tests_passed",
        entity_key="payments",
        state_hash="sha256:abc",
        run_id="r1",
        seq=1,
        exp=1_900_000_000,
        nonce="weak-key-1",
    )
    rcpt_payload = {
        "action_hash": "a" * 64,
        "allowed": True,
        "entity_key": "payments",
        "executed_at": 1_765_000_000,
        "proof_bundle_hash": "b" * 64,
        "receipt_nonce": "rcpt-1",
        "receiver_id": "srv-1",
        "state_hash": "sha256:abc",
        "tool": "deploy.prod",
        "verdict_hash": "c" * 64,
    }
    sk, _pk = qadar_core.keygen()
    signed_rcpt = json.loads(qadar_core.sign_receipt_json(sk, json.dumps(rcpt_payload)))

    for weak_pk in (
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ):
        att_res = json.loads(
            qadar_core.verify_attestation_json(json.dumps(att), weak_pk, 1_765_000_000)
        )
        assert att_res["valid"] is False
        assert "weak" in (att_res["error"] or "").lower()

        rcpt_ok, rcpt_err = verify_receipt(signed_rcpt, weak_pk)
        assert rcpt_ok is False
        assert rcpt_err is not None and "weak" in rcpt_err.lower()

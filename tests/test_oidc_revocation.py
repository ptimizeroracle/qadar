"""Adversarial security & conformance tests for GitHub Actions OIDC/JWKS & revocation (qadar#42).

100% stdlib-only (no PyJWT or cryptography dependency) — signs real 2048-bit
and weak 1024-bit RS256 JWTs using RFC 8017 §9.2 EMSA-PKCS1-v1_5 SHA-256 and
verifies them through the compiled Rust ``qadar_core`` kernel, ``JwksCache``,
``ActionGuard``, ``SQLiteNonceStore``, and ``qadar attest-oidc`` CLI.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import pytest

from qadar import (
    GITHUB_OIDC_ISS,
    ActionGuard,
    AttestationIssuer,
    GithubOidcPolicy,
    JwksCache,
    JwksFetchError,
    ProofBundle,
    SQLiteNonceStore,
    build_oidc_attestation,
    sign_key_set,
    verify_oidc_jwt,
    verify_signed_key_set,
)
from qadar.cli import main as cli_main

# Test-only RSA keypairs (never used for real secrets).
_RSA2048 = {
    "n": (
        "y8lyLCuulIJ0UQRpiZwZjz3vo_11__PVm7EexMu9Rt_XDyQhjrppjhdySyPiFLDT9WrCeyTfXVNw-"
        "O6ZksNfKqP8JTCgue5OBPPUd41nyCDGb-5At32tCa2ESv8qp78Hj0gm9X2vadt0aaXwtcpR_-"
        "Xrr3WUIpQ1rzlHSduBmcyf7Js8PtL74J4g94Kn-J51Rclxge5So20f8GfdJTPmLipkWpCOCW4j0USR"
        "nh_v_OB7c9reqVpyxoqUV7oKHfGWWiML-6Wa4o3zaI-us4HHXtTq-I3JZ_dUGgxgqICLyMECbrjBJZ"
        "PxeS08ISdbWmawPNj9oQkivVhbWamsbXXh2Q"
    ),
    "e": "AQAB",
    "d": (
        "S_cF9m06IOYYUfMhHEjyRjFCWZEsIYNVhzoZTCbeocLjOiOv1rKqkmsvEc-IgUoBWSS45oqyMOnf3"
        "Qukd88YdJ64aWydHXI15ya1dvNhUnrVPfhEa6IPlOH3xLUlw240dTbiPvThJMbHuHJBLqMCui-"
        "NEdT0qYcyE-V4K5IF17yChviZ1II_KfFIU8m_anLeOKAYM4q5gfKeVHVGFiqSmx3VxZGk-EkQJ7xZ"
        "xXjN8uGY10jdA2_qeK7BfqyGHn8p8AfMFxag15RC7BXcvdHDu5DEXMUbAlE-odHcFjzN4vDUCuS-"
        "zeLuLCmbu5sY4CyeNBmeKk3A1XRrXkR-s4ntWQ"
    ),
}

_RSA1024 = {
    "n": (
        "wg47jEBie8m8mwCRG-mT89izr9BjMLSccNufcvm02sYZ_nCCrqu1JdXe8JbbMkYdXyetGLUExJtJQ"
        "VB6DG2z86VciWQVhxhnMZ6AdbDz17ihfMuVNXSYuw0n-02EO9zZ9Wy56qk7WyPnoipM-JJsueDBXo"
        "tfjmWJzD1oqcFAaS0"
    ),
    "e": "AQAB",
    "d": (
        "eBDgTS3FAXxXgrv-DHwf-773pm9T_92v8bAhXr0bZkUt7hzk7nf1E9zZHJjqNJfnMmnVErVlptPBp"
        "nTJnwj9Tk4EUnfA90Z_dSvqHjmLrJX9ufN2SrdpDIr5FXNoHGNxCEPZz5UPeRrgK8tugEe0dijtr-"
        "yXybYrLWUk3DuudwE"
    ),
}

# RFC 8017 §9.2 ASN.1 DER DigestInfo prefix for SHA-256.
_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
_NOW = 1_900_000_050


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode((s + ("=" * (-len(s) % 4))).encode("ascii"))


def _sign_rs256_jwt(
    key: dict[str, str],
    header: dict[str, Any] | str,
    payload: dict[str, Any] | str,
) -> str:
    hdr_bytes = (
        header.encode("utf-8")
        if isinstance(header, str)
        else json.dumps(header, separators=(",", ":")).encode("utf-8")
    )
    pay_bytes = (
        payload.encode("utf-8")
        if isinstance(payload, str)
        else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{_b64url_encode(hdr_bytes)}.{_b64url_encode(pay_bytes)}"

    n_bytes = _b64url_decode(key["n"])
    n = int.from_bytes(n_bytes, "big")
    d = int.from_bytes(_b64url_decode(key["d"]), "big")
    k = len(n_bytes)

    digest = hashlib.sha256(signing_input.encode("ascii")).digest()
    t = _SHA256_DIGEST_INFO_PREFIX + digest
    ps = b"\xff" * (k - len(t) - 3)
    em = b"\x00\x01" + ps + b"\x00" + t
    sig_int = pow(int.from_bytes(em, "big"), d, n)
    sig_bytes = sig_int.to_bytes(k, "big")
    return f"{signing_input}.{_b64url_encode(sig_bytes)}"


def _jwk(key: dict[str, str], kid: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "alg": "RS256",
        "e": key["e"],
        "kid": kid,
        "kty": "RSA",
        "n": key["n"],
        "use": "sig",
    }
    out.update(extra)
    return out


def _valid_claims(**overrides: Any) -> dict[str, Any]:
    claims: dict[str, Any] = {
        "aud": "https://qadar.prod/deploy",
        "exp": _NOW + 250,
        "iat": _NOW - 50,
        "iss": GITHUB_OIDC_ISS,
        "job_workflow_ref": "ptimizeroracle/qadar/.github/workflows/ci.yml@refs/heads/master",
        "jti": "gha-jti-0001",
        "nbf": _NOW - 50,
        "ref": "refs/heads/master",
        "repository": "ptimizeroracle/qadar",
        "repository_id": "987654",
        "repository_owner": "ptimizeroracle",
        "repository_owner_id": "123456",
        "sha": "deadbeef1234567890",
        "sub": "repo:ptimizeroracle@123456/qadar@987654:ref:refs/heads/master",
    }
    claims.update(overrides)
    return claims


def _valid_policy(**overrides: Any) -> GithubOidcPolicy:
    params: dict[str, Any] = {
        "expected_aud": "https://qadar.prod/deploy",
        "expected_issuer": GITHUB_OIDC_ISS,
        "git_ref": "refs/heads/master",
        "job_workflow_ref": "ptimizeroracle/qadar/.github/workflows/ci.yml@refs/heads/master",
        "leeway_secs": 0,
        "repository": "ptimizeroracle/qadar",
        "repository_id": "987654",
        "repository_owner": "ptimizeroracle",
        "repository_owner_id": "123456",
        "sha": "deadbeef1234567890",
    }
    params.update(overrides)
    return GithubOidcPolicy(**params)


def test_keyless_github_oidc_end_to_end_with_sqlite_jti_replay(tmp_path: Path) -> None:
    human = AttestationIssuer.generate("human-approver")
    policy = _valid_policy()
    jwks_bytes = json.dumps({"keys": [_jwk(_RSA2048, "gh-2026-a")]}).encode("utf-8")
    cache = JwksCache(fetcher=lambda _url: (jwks_bytes, 3600))
    db_path = tmp_path / "replay.sqlite3"

    guard = ActionGuard(
        trusted_issuers={"human-approver#h1": human.public_key_hex},
        rules="builtin:proof-carrying-deploy",
        nonce_store=SQLiteNonceStore(db_path),
        oidc_policies={"ci-runner": policy},
        jwks_provider=cache,
    )

    jwt = _sign_rs256_jwt(
        _RSA2048,
        {"alg": "RS256", "kid": "gh-2026-a", "typ": "JWT"},
        _valid_claims(jti="jti-unique-1"),
    )
    ci_att = build_oidc_attestation(
        jwt,
        issuer="ci-runner",
        predicate="tests_passed",
        entity_key="payments",
        run_id="gha-run-1",
        seq=1,
    )
    hu_att = human.attest(
        predicate="human_approved",
        entity_key="payments",
        state_hash="deadbeef1234567890",
        run_id="gha-run-1",
        seq=2,
        exp=_NOW + 250,
        nonce="hu-n-1",
        kid="h1",
    )
    bundle = ProofBundle([ci_att, hu_att])

    v1 = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="deadbeef1234567890",
        proof=bundle,
        now_epoch=_NOW,
    )
    assert v1.allowed is True
    assert v1.accepted_attestation_count == 2
    assert cache.fetch_count == 1

    # Fresh ActionGuard backed by the same SQLite store MUST reject OIDC jti replay.
    guard2 = ActionGuard(
        trusted_issuers={"human-approver#h1": human.public_key_hex},
        rules="builtin:proof-carrying-deploy",
        nonce_store=SQLiteNonceStore(db_path),
        oidc_policies={"ci-runner": policy},
        jwks_provider=cache,
    )
    hu_att2 = human.attest(
        predicate="human_approved",
        entity_key="payments",
        state_hash="deadbeef1234567890",
        run_id="gha-run-1",
        seq=3,
        exp=_NOW + 250,
        nonce="hu-n-2",
        kid="h1",
    )
    v2 = guard2.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="deadbeef1234567890",
        proof=ProofBundle([ci_att, hu_att2]),
        now_epoch=_NOW,
    )
    assert v2.allowed is False
    assert any(r.reason == "replay_nonce" for r in v2.rejected_attestations)


def test_oidc_negative_exploit_matrix_and_zero_jwt_leakage() -> None:
    snap = {
        "expires_at": _NOW + 3600,
        "issuer": GITHUB_OIDC_ISS,
        "keys": [_jwk(_RSA2048, "gh-good"), _jwk(_RSA1024, "gh-weak")],
    }
    policy = _valid_policy()

    # 1. alg: none / NoNe / HS256 signed with RSA modulus bytes (algorithm confusion)
    for alg in ("none", "NoNe", "HS256", "ES256"):
        hdr_b64 = _b64url_encode(json.dumps({"alg": alg, "kid": "gh-good"}).encode("utf-8"))
        pay_b64 = _b64url_encode(json.dumps(_valid_claims()).encode("utf-8"))
        sig = hmac.new(
            _b64url_decode(_RSA2048["n"]),
            f"{hdr_b64}.{pay_b64}".encode("ascii"),
            hashlib.sha256,
        ).digest()
        forged = f"{hdr_b64}.{pay_b64}.{_b64url_encode(sig)}"
        ok, claims, err = verify_oidc_jwt(forged, snap, policy, now_epoch=_NOW)
        assert ok is False and claims is None and err is not None
        assert forged not in err

    # 2. Forbidden headers: jku, x5u, jwk, zip
    for extra_hdr in (
        {"jku": "https://attacker.example/jwks"},
        {"x5u": "https://attacker.example/cert.pem"},
        {"jwk": _jwk(_RSA2048, "gh-good")},
        {"zip": "DEF"},
    ):
        hdr = {"alg": "RS256", "kid": "gh-good", **extra_hdr}
        tok = _sign_rs256_jwt(_RSA2048, hdr, _valid_claims())
        ok, _, err = verify_oidc_jwt(tok, snap, policy, now_epoch=_NOW)
        assert ok is False and err is not None and tok not in err

    # 3. kid traversal, numeric kid, unknown kid (zero fallback to gh-good)
    for bad_kid in ("../etc/passwd", 12345, "unknown-kid-xyz"):
        tok = _sign_rs256_jwt(_RSA2048, {"alg": "RS256", "kid": bad_kid}, _valid_claims())
        ok, _, err = verify_oidc_jwt(tok, snap, policy, now_epoch=_NOW)
        assert ok is False and err is not None and tok not in err

    # 4. Weak 1024-bit RSA JWK rejected
    weak_tok = _sign_rs256_jwt(_RSA1024, {"alg": "RS256", "kid": "gh-weak"}, _valid_claims())
    ok, _, err = verify_oidc_jwt(weak_tok, snap, policy, now_epoch=_NOW)
    assert ok is False and err is not None and "2048" in err and weak_tok not in err

    # 5. Array-typed iss (CVE-2025-30144), prefix-matched iss, duplicate JSON keys, 5-part JWE, >8KB
    arr_iss = _sign_rs256_jwt(
        _RSA2048,
        {"alg": "RS256", "kid": "gh-good"},
        _valid_claims(iss=[GITHUB_OIDC_ISS]),
    )
    assert verify_oidc_jwt(arr_iss, snap, policy, now_epoch=_NOW)[0] is False

    prefix_iss = _sign_rs256_jwt(
        _RSA2048,
        {"alg": "RS256", "kid": "gh-good"},
        _valid_claims(iss=f"{GITHUB_OIDC_ISS}.evil.example"),
    )
    assert verify_oidc_jwt(prefix_iss, snap, policy, now_epoch=_NOW)[0] is False

    dup_json = (
        '{"iss":"https://evil.example","iss":"https://token.actions.githubusercontent.com",'
        '"aud":"https://qadar.prod/deploy","sub":"repo:a/b","jti":"j1",'
        f'"exp":{_NOW + 100},"nbf":{_NOW - 10},"iat":{_NOW - 10}}}'
    )
    dup_tok = _sign_rs256_jwt(_RSA2048, {"alg": "RS256", "kid": "gh-good"}, dup_json)
    ok, _, err = verify_oidc_jwt(dup_tok, snap, policy, now_epoch=_NOW)
    assert ok is False and err is not None and dup_tok not in err

    assert verify_oidc_jwt("a.b.c.d.e", snap, policy, now_epoch=_NOW)[0] is False
    huge = f"{'a' * 3000}.{'b' * 3000}.{'c' * 3000}"
    ok, _, err = verify_oidc_jwt(huge, snap, policy, now_epoch=_NOW)
    assert ok is False and err is not None and huge not in err

    # 6. Cross-repo / immutable owner_id / repo_id / workflow_ref / aud spoofing
    for override in (
        {"repository_owner_id": "999999"},
        {"repository_id": "111111"},
        {"job_workflow_ref": "evil/repo/.github/workflows/ci.yml@refs/heads/main"},
        {"aud": "https://other.service"},
        {"sha": "0000000000"},
    ):
        spoof = _sign_rs256_jwt(
            _RSA2048,
            {"alg": "RS256", "kid": "gh-good"},
            _valid_claims(**override),
        )
        ok, _, err = verify_oidc_jwt(spoof, snap, policy, now_epoch=_NOW)
        assert ok is False and err is not None and spoof not in err


def test_jwks_cache_https_pinning_fail_closed_expiry_and_unknown_kid_rate_limit() -> None:
    with pytest.raises(ValueError, match="https://"):
        JwksCache(jwks_url="http://token.actions.githubusercontent.com/.well-known/jwks")

    calls = 0
    should_fail = False
    jwks_v1 = json.dumps({"keys": [_jwk(_RSA2048, "k1")]}).encode("utf-8")

    def fetcher(_url: str) -> tuple[bytes, int | None]:
        nonlocal calls
        calls += 1
        if should_fail:
            raise JwksFetchError("upstream 503")
        return jwks_v1, 60

    cache = JwksCache(min_refetch_interval_secs=30.0, fetcher=fetcher)
    snap1 = cache.get_snapshot(now_epoch=1000)
    assert snap1["expires_at"] == 1060
    assert calls == 1

    # Burst of 20 unknown-kid lookups within min_refetch_interval_secs (CVE-2026-48524):
    # MUST NOT trigger upstream fetches while < 30s elapsed.
    for i in range(20):
        cache.get_snapshot(now_epoch=1010, required_kid=f"unknown-{i}")
    assert calls == 1

    # Once >= 30s elapsed, a single refetch is permitted.
    cache.get_snapshot(now_epoch=1035, required_kid="unknown-new")
    assert calls == 2

    # When cache expires and refresh fails, MUST fail closed (never return stale snapshot!).
    should_fail = True
    with pytest.raises(JwksFetchError):
        cache.get_snapshot(now_epoch=1200)

    # ActionGuard wired to this expired failing cache MUST deny the action fail-closed.
    human = AttestationIssuer.generate("human-approver")
    guard = ActionGuard(
        trusted_issuers={"human-approver": human.public_key_hex},
        rules="builtin:proof-carrying-deploy",
        oidc_policies={"ci-runner": _valid_policy()},
        jwks_provider=cache,
    )
    jwt = _sign_rs256_jwt(
        _RSA2048,
        {"alg": "RS256", "kid": "k1"},
        _valid_claims(exp=1500, nbf=900, iat=900),
    )
    ci_att = build_oidc_attestation(
        jwt, issuer="ci-runner", predicate="tests_passed", entity_key="payments", seq=1
    )
    hu_att = human.attest(
        predicate="human_approved",
        entity_key="payments",
        state_hash="deadbeef1234567890",
        seq=2,
        exp=1500,
        nonce="hu-exp-1",
    )
    verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="deadbeef1234567890",
        proof=ProofBundle([ci_att, hu_att]),
        now_epoch=1200,
    )
    assert verdict.allowed is False
    assert any(r.reason == "missing_jwks_snapshot" for r in verdict.rejected_attestations)


def test_signed_key_set_dynamic_rotation_and_offboarding_revocation() -> None:
    authority = AttestationIssuer.generate("sec-authority")
    ci = AttestationIssuer.generate("ci-runner")
    alice = AttestationIssuer.generate("human-approver")
    bob = AttestationIssuer.generate("human-approver")

    guard = ActionGuard(
        trusted_issuers={
            "ci-runner": ci.public_key_hex,
            "human-approver#alice": alice.public_key_hex,
        },
        rules="builtin:proof-carrying-deploy",
    )

    # Alice can approve initially.
    bundle_a = ProofBundle(
        [
            ci.attest(
                predicate="tests_passed",
                entity_key="payments",
                state_hash="sha:1",
                seq=1,
                exp=_NOW + 300,
                nonce="c1",
            ),
            alice.attest(
                predicate="human_approved",
                entity_key="payments",
                state_hash="sha:1",
                seq=2,
                exp=_NOW + 300,
                nonce="a1",
                kid="alice",
            ),
        ]
    )
    assert (
        guard.verify(
            tool="deploy.prod",
            entity_key="payments",
            state_hash="sha:1",
            proof=bundle_a,
            now_epoch=_NOW,
        ).allowed
        is True
    )

    # Offboard Alice & onboard Bob via Ed25519-signed dynamic key-set snapshot (zero redeploy).
    ks_v2 = sign_key_set(
        authority._signing_key_hex,
        issuer="sec-authority",
        seq=2,
        issued_at=_NOW,
        exp=_NOW + 600,
        trusted_issuers={"human-approver#bob": bob.public_key_hex},
        revoked_kids=["human-approver#alice"],
    )
    ok, err = guard.apply_signed_key_set(ks_v2, authority.public_key_hex, now_epoch=_NOW)
    assert ok is True and err is None

    # Stale/replayed seq <= 2 MUST be rejected so attacker cannot undo revocation.
    ks_stale = sign_key_set(
        authority._signing_key_hex,
        issuer="sec-authority",
        seq=1,
        issued_at=_NOW,
        exp=_NOW + 600,
        revoked_kids=[],
    )
    ok_stale, err_stale = guard.apply_signed_key_set(
        ks_stale, authority.public_key_hex, now_epoch=_NOW
    )
    assert ok_stale is False and err_stale is not None and "stale" in err_stale

    # Expired signed key-set snapshot MUST fail closed.
    ok_exp, _ = verify_signed_key_set(ks_v2, authority.public_key_hex, now_epoch=_NOW + 600)
    assert ok_exp is False

    # Alice's new attestation is now rejected with key_revoked.
    bundle_a2 = ProofBundle(
        [
            ci.attest(
                predicate="tests_passed",
                entity_key="payments",
                state_hash="sha:2",
                seq=1,
                exp=_NOW + 300,
                nonce="c2",
            ),
            alice.attest(
                predicate="human_approved",
                entity_key="payments",
                state_hash="sha:2",
                seq=2,
                exp=_NOW + 300,
                nonce="a2",
                kid="alice",
            ),
        ]
    )
    v_alice = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:2",
        proof=bundle_a2,
        now_epoch=_NOW,
    )
    assert v_alice.allowed is False
    assert any(r.reason == "key_revoked" for r in v_alice.rejected_attestations)

    # Bob's attestation is immediately accepted without restarting the guard.
    bundle_b = ProofBundle(
        [
            ci.attest(
                predicate="tests_passed",
                entity_key="payments",
                state_hash="sha:2",
                seq=1,
                exp=_NOW + 300,
                nonce="c3",
            ),
            bob.attest(
                predicate="human_approved",
                entity_key="payments",
                state_hash="sha:2",
                seq=2,
                exp=_NOW + 300,
                nonce="b1",
                kid="bob",
            ),
        ]
    )
    assert (
        guard.verify(
            tool="deploy.prod",
            entity_key="payments",
            state_hash="sha:2",
            proof=bundle_b,
            now_epoch=_NOW,
        ).allowed
        is True
    )


def test_cli_attest_oidc_writes_bundle_without_leaking_raw_jwt(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    jwt = _sign_rs256_jwt(
        _RSA2048,
        {"alg": "RS256", "kid": "gh-cli-1"},
        _valid_claims(jti="jti-cli-99"),
    )
    jwt_file = tmp_path / "gha.jwt"
    jwt_file.write_text(jwt, encoding="utf-8")
    out_file = tmp_path / "proof.json"

    rc = cli_main(
        [
            "attest-oidc",
            "--issuer",
            "ci-runner",
            "--predicate",
            "tests_passed",
            "--entity",
            "payments",
            "--jwt-file",
            str(jwt_file),
            "--out",
            str(out_file),
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    # Raw JWT MUST NEVER appear in CLI stdout/stderr (GHSA-f9f8-rm49-7jv2).
    assert jwt not in captured.out
    assert jwt not in captured.err

    summary = json.loads(captured.out)
    assert summary["attested"] is True
    assert summary["alg"] == "github-oidc-rs256"
    assert summary["nonce"] == "jti-cli-99"

    bundle = ProofBundle.from_json(out_file.read_text(encoding="utf-8"))
    assert len(bundle) == 1
    assert bundle.attestations[0]["alg"] == "github-oidc-rs256"
    assert bundle.attestations[0]["payload"]["state_hash"] == "deadbeef1234567890"

"""Keyless GitHub Actions OIDC / JWKS federation and signed key-set helpers (`qadar#42`).

Zero external runtime dependencies (Python standard library + ``qadar_core``):
- :class:`GithubOidcPolicy`: Typed relying-party policy pinning ``expected_aud``,
  immutable ``repository_owner_id``/``repository_id``, and ``job_workflow_ref``.
- :class:`JwksCache`: Thread-safe pinned HTTPS JWKS cache with no-redirect
  enforcement, response-size cap, ``Cache-Control: max-age`` TTL, fail-closed
  expiry, and rate-limited refetch on unknown ``kid`` (``CVE-2026-48524``).
- :func:`build_oidc_attestation`: Wraps a GitHub Actions OIDC RS256 JWT into a
  ``github-oidc-rs256`` attestation envelope bound to ``jti``, ``exp``, and ``sha``.
- :func:`sign_key_set` / :func:`verify_signed_key_set`: Ed25519-signed dynamic
  key-set & revocation snapshot helpers backed by ``qadar_core``.
"""

from __future__ import annotations

import base64
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from qadar import _native as qadar_core

GITHUB_OIDC_ISS = "https://token.actions.githubusercontent.com"
GITHUB_JWKS_URL = "https://token.actions.githubusercontent.com/.well-known/jwks"
MAX_JWT_BYTES = 8 * 1024
MAX_JWKS_RESPONSE_BYTES = 256 * 1024
DEFAULT_JWKS_TTL_SECS = 3600
MAX_JWKS_TTL_SECS = 3600
DEFAULT_MIN_REFETCH_INTERVAL_SECS = 30.0
_MAX_AGE_RE = re.compile(r"(?:^|,)\s*max-age\s*=\s*(\d+)", re.IGNORECASE)
_KID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


class JwksFetchError(RuntimeError):
    """Raised when a pinned JWKS snapshot cannot be fetched or has expired fail-closed."""


@dataclass(frozen=True)
class GithubOidcPolicy:
    """Relying-party policy for verifying GitHub Actions OIDC RS256 JWTs."""

    expected_aud: str
    expected_issuer: str = GITHUB_OIDC_ISS
    repository_owner: str | None = None
    repository_owner_id: str | None = None
    repository_id: str | None = None
    repository: str | None = None
    git_ref: str | None = None
    sha: str | None = None
    job_workflow_ref: str | None = None
    leeway_secs: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.expected_aud, str) or not self.expected_aud.strip():
            raise ValueError("expected_aud must be a non-empty string")
        if not isinstance(self.expected_issuer, str) or not self.expected_issuer.strip():
            raise ValueError("expected_issuer must be a non-empty string")
        if (
            isinstance(self.leeway_secs, bool)
            or not isinstance(self.leeway_secs, int)
            or self.leeway_secs < 0
            or self.leeway_secs > 300
        ):
            raise ValueError("leeway_secs must be an integer between 0 and 300")

    def to_core_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "expected_aud": self.expected_aud,
            "expected_issuer": self.expected_issuer,
            "leeway_secs": int(self.leeway_secs),
        }
        for key in (
            "repository_owner",
            "repository_owner_id",
            "repository_id",
            "repository",
            "git_ref",
            "sha",
            "job_workflow_ref",
        ):
            val = getattr(self, key)
            if val is not None:
                out[key] = str(val)
        return out


def coerce_oidc_policy_dict(policy: GithubOidcPolicy | Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a :class:`GithubOidcPolicy` or mapping into the ``qadar-core`` JSON shape."""
    if isinstance(policy, GithubOidcPolicy):
        return policy.to_core_dict()
    if not isinstance(policy, Mapping):
        raise TypeError("oidc policy must be a GithubOidcPolicy or mapping")
    leeway = policy.get("leeway_secs", 0)
    return GithubOidcPolicy(
        expected_aud=str(policy.get("expected_aud", "")),
        expected_issuer=str(policy.get("expected_issuer", GITHUB_OIDC_ISS)),
        repository_owner=(
            None if policy.get("repository_owner") is None else str(policy["repository_owner"])
        ),
        repository_owner_id=(
            None
            if policy.get("repository_owner_id") is None
            else str(policy["repository_owner_id"])
        ),
        repository_id=(
            None if policy.get("repository_id") is None else str(policy["repository_id"])
        ),
        repository=None if policy.get("repository") is None else str(policy["repository"]),
        git_ref=None if policy.get("git_ref") is None else str(policy["git_ref"]),
        sha=None if policy.get("sha") is None else str(policy["sha"]),
        job_workflow_ref=(
            None if policy.get("job_workflow_ref") is None else str(policy["job_workflow_ref"])
        ),
        leeway_secs=int(leeway) if not isinstance(leeway, bool) else -1,
    ).to_core_dict()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise JwksFetchError(f"HTTP redirect ({code}) rejected on pinned HTTPS endpoint")


def _validate_pinned_https_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError("pinned OIDC/JWKS URL must use https:// with an explicit host")
    return url.strip()


def _parse_max_age(cache_control: str | None) -> int | None:
    if not cache_control:
        return None
    match = _MAX_AGE_RE.search(cache_control)
    if match is None:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def _default_https_jwks_fetch(
    url: str,
    *,
    timeout: float,
    max_response_bytes: int,
) -> tuple[bytes, int | None]:
    pinned_url = _validate_pinned_https_url(url)
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )
    req = urllib.request.Request(
        pinned_url,
        headers={"Accept": "application/json", "User-Agent": "qadar-oidc-jwks/0.2"},
        method="GET",
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                raise JwksFetchError(f"JWKS endpoint returned HTTP {status}")
            raw = resp.read(max_response_bytes + 1)
            if len(raw) > max_response_bytes:
                raise JwksFetchError(
                    f"JWKS response exceeded maximum cap of {max_response_bytes} bytes"
                )
            cache_control = resp.headers.get("Cache-Control") if resp.headers else None
            return raw, _parse_max_age(cache_control)
    except JwksFetchError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise JwksFetchError(f"JWKS HTTPS fetch failed: {exc}") from exc


class JwksCache:
    """Thread-safe pinned HTTPS JWKS cache with fail-closed expiry & refetch rate limiting."""

    def __init__(
        self,
        *,
        issuer: str = GITHUB_OIDC_ISS,
        jwks_url: str = GITHUB_JWKS_URL,
        default_ttl_secs: int = DEFAULT_JWKS_TTL_SECS,
        max_ttl_secs: int = MAX_JWKS_TTL_SECS,
        min_refetch_interval_secs: float = DEFAULT_MIN_REFETCH_INTERVAL_SECS,
        timeout_secs: float = 5.0,
        max_response_bytes: int = MAX_JWKS_RESPONSE_BYTES,
        fetcher: Callable[[str], tuple[bytes, int | None]] | None = None,
    ) -> None:
        if not isinstance(issuer, str) or not issuer.strip():
            raise ValueError("issuer must be a non-empty string")
        self.issuer = issuer.strip()
        self.jwks_url = _validate_pinned_https_url(jwks_url)
        if default_ttl_secs <= 0 or max_ttl_secs <= 0:
            raise ValueError("TTL values must be positive integers")
        if min_refetch_interval_secs < 0:
            raise ValueError("min_refetch_interval_secs must be non-negative")
        self._default_ttl_secs = min(int(default_ttl_secs), int(max_ttl_secs))
        self._max_ttl_secs = int(max_ttl_secs)
        self._min_refetch_interval_secs = float(min_refetch_interval_secs)
        self._timeout_secs = float(timeout_secs)
        self._max_response_bytes = int(max_response_bytes)
        self._fetcher = fetcher
        self._lock = threading.Lock()
        self._snapshot: dict[str, Any] | None = None
        self._last_fetch_epoch: float | None = None
        self._fetch_count: int = 0

    @property
    def fetch_count(self) -> int:
        with self._lock:
            return self._fetch_count

    def _fetch_locked(self, now_epoch: int) -> dict[str, Any]:
        self._last_fetch_epoch = float(now_epoch)
        self._fetch_count += 1
        if self._fetcher is not None:
            raw_bytes, max_age = self._fetcher(self.jwks_url)
        else:
            raw_bytes, max_age = _default_https_jwks_fetch(
                self.jwks_url,
                timeout=self._timeout_secs,
                max_response_bytes=self._max_response_bytes,
            )
        if len(raw_bytes) > self._max_response_bytes:
            raise JwksFetchError("JWKS response exceeded maximum size cap")
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise JwksFetchError(f"malformed JWKS JSON: {exc}") from exc
        if not isinstance(parsed, dict) or not isinstance(parsed.get("keys"), list):
            raise JwksFetchError("JWKS JSON must contain a top-level 'keys' list")

        ttl = self._default_ttl_secs
        if max_age is not None:
            ttl = max(1, min(int(max_age), self._max_ttl_secs))

        snapshot = {
            "issuer": self.issuer,
            "keys": parsed["keys"],
            "expires_at": int(now_epoch) + ttl,
        }
        self._snapshot = snapshot
        return snapshot

    def get_snapshot(
        self,
        *,
        now_epoch: int | None = None,
        required_kid: str | None = None,
    ) -> dict[str, Any]:
        """Return a fresh pinned JWKS snapshot dict for ``qadar-core``.

        - Fails closed (raises :class:`JwksFetchError`) if the cached snapshot is
          expired and refreshing fails. Never serves stale expired keys.
        - Rate-limits early refetch on an unknown ``required_kid`` using
          ``min_refetch_interval_secs`` (mitigates ``CVE-2026-48524``).
        """
        effective_now = int(time.time()) if now_epoch is None else int(now_epoch)
        with self._lock:
            snap = self._snapshot
            if snap is None or int(snap["expires_at"]) <= effective_now:
                # Expired or empty: MUST refresh; fail closed if refresh fails.
                return self._fetch_locked(effective_now)

            if required_kid is not None and _KID_RE.match(required_kid):
                known_kids = {
                    str(k.get("kid", "")) for k in snap.get("keys", []) if isinstance(k, Mapping)
                }
                if required_kid not in known_kids:
                    can_refetch = (
                        self._last_fetch_epoch is None
                        or (float(effective_now) - self._last_fetch_epoch)
                        >= self._min_refetch_interval_secs
                    )
                    if can_refetch:
                        try:
                            return self._fetch_locked(effective_now)
                        except JwksFetchError:
                            # Current snapshot is still unexpired; return it rather
                            # than allowing unknown-kid DoS to wipe valid keys.
                            return snap
            return snap


def _b64url_nopad_decode(segment: str) -> bytes:
    if not segment or "=" in segment:
        raise ValueError("invalid base64url segment")
    padded = segment + ("=" * (-len(segment) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def extract_unverified_jwt_kid(raw_jwt: str) -> str | None:
    """Safely inspect an unverified RS256 JWT header ``kid`` for cache lookup."""
    if not isinstance(raw_jwt, str) or len(raw_jwt) > MAX_JWT_BYTES:
        return None
    parts = raw_jwt.split(".")
    if len(parts) != 3 or any(not p for p in parts):
        return None
    try:
        hdr = json.loads(_b64url_nopad_decode(parts[0]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(hdr, dict) or hdr.get("alg") != "RS256":
        return None
    kid = hdr.get("kid")
    if isinstance(kid, str) and _KID_RE.match(kid):
        return kid
    return None


def build_oidc_attestation(
    raw_jwt: str,
    *,
    issuer: str,
    predicate: str,
    entity_key: str,
    state_hash: str = "",
    run_id: str = "",
    seq: int = 1,
    exp: int | None = None,
    aud: str = "",
    action_hash: str = "",
    status: str = "ok",
) -> dict[str, Any]:
    """Wrap a GitHub Actions OIDC RS256 JWT into a ``github-oidc-rs256`` attestation envelope.

    Binds ``payload.nonce`` to the JWT ``jti``, caps ``payload.exp`` at the JWT
    ``exp``, and defaults ``payload.state_hash`` to the JWT ``sha`` claim when
    omitted. Never includes raw JWT bytes in error messages.
    """
    if not isinstance(raw_jwt, str) or not raw_jwt.strip():
        raise ValueError("raw_jwt must be a non-empty string")
    token = raw_jwt.strip()
    if len(token) > MAX_JWT_BYTES:
        raise ValueError(f"OIDC JWT exceeds maximum length of {MAX_JWT_BYTES} bytes")
    parts = token.split(".")
    if len(parts) != 3 or any(not p for p in parts):
        raise ValueError("OIDC JWT must have exactly 3 dot-separated base64url segments")

    try:
        hdr = json.loads(_b64url_nopad_decode(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url_nopad_decode(parts[1]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"malformed OIDC JWT header/payload JSON: {type(exc).__name__}") from None

    if not isinstance(hdr, dict) or not isinstance(claims, dict):
        raise ValueError("OIDC JWT header and payload must decode to JSON objects")
    kid = hdr.get("kid")
    if not isinstance(kid, str) or not _KID_RE.match(kid):
        raise ValueError("OIDC JWT header missing valid string kid")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti.strip():
        raise ValueError("OIDC JWT payload missing non-empty string jti")
    jwt_exp = claims.get("exp")
    if isinstance(jwt_exp, bool) or not isinstance(jwt_exp, int) or jwt_exp <= 0:
        raise ValueError("OIDC JWT payload missing positive integer exp")

    resolved_exp = jwt_exp if exp is None else min(int(exp), jwt_exp)
    resolved_state_hash = state_hash or (
        str(claims["sha"]) if isinstance(claims.get("sha"), str) else ""
    )

    payload: dict[str, Any] = {
        "action_hash": action_hash,
        "entity_key": entity_key,
        "exp": resolved_exp,
        "issuer": issuer,
        "nonce": jti,
        "predicate": predicate,
        "run_id": run_id,
        "seq": int(seq),
        "state_hash": resolved_state_hash,
        "status": status,
    }
    if aud:
        payload["aud"] = str(aud)

    return {
        "alg": "github-oidc-rs256",
        "kid": kid,
        "oidc_jwt": token,
        "payload": payload,
        "signature_hex": "",
    }


def fetch_github_actions_oidc_jwt(
    *,
    audience: str,
    request_url: str | None = None,
    request_token: str | None = None,
    timeout_secs: float = 5.0,
) -> str:
    """Request a short-lived OIDC JWT from the GitHub Actions runtime token endpoint."""
    if not audience or not audience.strip():
        raise ValueError("audience must be a non-empty string")
    url = request_url or os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
    token = request_token or os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    if not url or not token:
        raise RuntimeError(
            "ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN are required "
            "(ensure workflow has `permissions: id-token: write`)"
        )
    pinned_url = _validate_pinned_https_url(url)
    sep = "&" if "?" in pinned_url else "?"
    full_url = f"{pinned_url}{sep}audience={urllib.parse.quote(audience.strip(), safe='')}"

    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )
    req = urllib.request.Request(
        full_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "qadar-oidc-cli/0.2",
        },
        method="GET",
    )
    try:
        with opener.open(req, timeout=timeout_secs) as resp:
            raw = resp.read(MAX_JWT_BYTES + 2048)
    except (urllib.error.URLError, TimeoutError, OSError, JwksFetchError) as exc:
        raise RuntimeError(f"failed to request GitHub Actions OIDC JWT: {exc}") from None

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RuntimeError("GitHub Actions OIDC endpoint returned malformed JSON") from None

    val = parsed.get("value") if isinstance(parsed, dict) else None
    if not isinstance(val, str) or not val.strip():
        raise RuntimeError("GitHub Actions OIDC response missing 'value' JWT")
    if len(val) > MAX_JWT_BYTES:
        raise RuntimeError("GitHub Actions OIDC JWT exceeded 8 KiB ceiling")
    return val.strip()


def verify_oidc_jwt(
    raw_jwt: str,
    jwks_snapshot: Mapping[str, Any],
    policy: GithubOidcPolicy | Mapping[str, Any],
    *,
    now_epoch: int | None = None,
    revoked_kids: Sequence[str] | None = None,
    issuer_alias: str = "",
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Verify a GitHub Actions OIDC RS256 JWT via ``qadar_core.verify_oidc_jwt_json``."""
    effective_now = int(time.time()) if now_epoch is None else int(now_epoch)
    policy_dict = coerce_oidc_policy_dict(policy)
    revoked_json = json.dumps([str(k) for k in revoked_kids]) if revoked_kids is not None else None
    raw = qadar_core.verify_oidc_jwt_json(
        raw_jwt,
        json.dumps(dict(jwks_snapshot)),
        json.dumps(policy_dict),
        effective_now,
        revoked_json,
        str(issuer_alias),
    )
    parsed = json.loads(raw)
    return (
        bool(parsed.get("valid", False)),
        parsed.get("claims"),
        None if parsed.get("error") is None else str(parsed["error"]),
    )


def sign_key_set(
    signing_key_hex: str,
    *,
    issuer: str,
    seq: int,
    exp: int,
    issued_at: int | None = None,
    trusted_issuers: Mapping[str, str] | None = None,
    revoked_kids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Sign a dynamic key-set & revocation snapshot via ``qadar_core.sign_key_set_json``."""
    payload = {
        "exp": int(exp),
        "issued_at": int(time.time()) if issued_at is None else int(issued_at),
        "issuer": str(issuer),
        "revoked_kids": [str(k) for k in (revoked_kids or ())],
        "seq": int(seq),
        "trusted_issuers": {str(k): str(v) for k, v in (trusted_issuers or {}).items()},
    }
    raw = qadar_core.sign_key_set_json(signing_key_hex, json.dumps(payload, sort_keys=True))
    result: dict[str, Any] = json.loads(raw)
    return result


def verify_signed_key_set(
    signed_key_set: Mapping[str, Any],
    authority_pubkey_hex: str,
    *,
    now_epoch: int | None = None,
) -> tuple[bool, str | None]:
    """Verify an Ed25519-signed dynamic key-set & revocation snapshot via ``qadar_core``."""
    effective_now = int(time.time()) if now_epoch is None else int(now_epoch)
    raw = qadar_core.verify_signed_key_set_json(
        json.dumps(dict(signed_key_set)),
        authority_pubkey_hex,
        effective_now,
    )
    parsed = json.loads(raw)
    return (
        bool(parsed.get("valid", False)),
        None if parsed.get("error") is None else str(parsed["error"]),
    )

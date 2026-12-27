"""Proof-Carrying Agent Actions (PCA) SDK delegating directly to ``qadar_core``.

Implements the receiver-side zero-trust enforcement API from ``docs/PLAN.md`` §3.1:
- :class:`AttestationIssuer`: Ed25519 keypair + signed capability attestation minting.
- :class:`ProofBundle`: Untrusted-carrier container for signed attestations.
- :class:`ActionGuard`: Receiver-side verifier pinning trusted issuer public keys,
  tracking consumed ``(issuer, nonce)`` pairs for replay protection, and invoking
  ``qadar_core.verify_action_json``.
"""

from __future__ import annotations

import base64
import binascii
import copy
import functools
import hashlib
import inspect
import json
import secrets
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from qadar import _native as qadar_core
from qadar.checker import RuleViolation
from qadar.dsl import resolve_rules
from qadar.ir import CanonicalEvent
from qadar.oidc import (
    GithubOidcPolicy,
    JwksCache,
    JwksFetchError,
    coerce_oidc_policy_dict,
    extract_unverified_jwt_kid,
    verify_signed_key_set,
)
from qadar.store import InMemoryNonceStore, NonceStore
from qadar.webauthn import WebAuthnPolicy, coerce_webauthn_policy_dict


@dataclass(frozen=True)
class RejectedAttestation:
    """Record of an attestation rejected during cryptographic/freshness validation."""

    index: int
    issuer: str
    predicate: str
    nonce: str
    reason: str

    @classmethod
    def from_core_dict(cls, data: Mapping[str, Any]) -> RejectedAttestation:
        return cls(
            index=int(data["index"]),
            issuer=str(data["issuer"]),
            predicate=str(data["predicate"]),
            nonce=str(data["nonce"]),
            reason=str(data["reason"]),
        )


@dataclass(frozen=True)
class Verdict:
    """Structured authorization verdict returned by :meth:`ActionGuard.verify`."""

    allowed: bool
    violations: list[RuleViolation] = field(default_factory=list)
    rejected_attestations: list[RejectedAttestation] = field(default_factory=list)
    accepted_attestation_count: int = 0
    receipt: dict[str, Any] | None = None


def compute_action_hash(params: Mapping[str, Any]) -> str:
    """Compute a deterministic ``sha256:<64-hex>`` digest over canonical JSON action parameters.

    Binds high-stakes action arguments (for example refund amount, currency,
    recipient, and order ID) so an approval minted for one parameter set cannot
    be replayed against swapped parameters.
    """
    if not isinstance(params, Mapping):
        raise TypeError("params must be a mapping")
    canonical = json.dumps(
        dict(params),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(canonical).hexdigest()}"


def verify_receipt(
    receipt: dict[str, Any],
    receiver_pubkey_hex: str,
) -> tuple[bool, str | None]:
    """Verify a signed bilateral execution receipt via ``qadar_core.verify_receipt_json``.

    Fail-closed: returns ``(True, None)`` only when the receipt parses as a
    ``SignedExecutionReceipt`` and its Ed25519 signature strictly verifies
    against ``receiver_pubkey_hex``; otherwise returns ``(False, error_message)``.
    """
    if not isinstance(receipt, Mapping):
        return False, "receipt must be a dict"
    if not isinstance(receiver_pubkey_hex, str) or not receiver_pubkey_hex.strip():
        return False, "receiver_pubkey_hex must be a non-empty hex string"
    try:
        receipt_json = json.dumps(dict(receipt), separators=(",", ":"), sort_keys=True)
    except (TypeError, ValueError) as exc:
        return False, f"invalid receipt JSON: {exc}"

    raw_outcome = qadar_core.verify_receipt_json(receipt_json, receiver_pubkey_hex)
    parsed = json.loads(raw_outcome)
    valid = bool(parsed.get("valid", False))
    error = parsed.get("error")
    return valid, (None if error is None else str(error))


def _format_rejection_message(verdict: Verdict) -> str:
    parts: list[str] = []
    if verdict.violations:
        viol_summary = "; ".join(f"[{v.rule_id}] {v.message}" for v in verdict.violations)
        parts.append(f"violations: {viol_summary}")
    if verdict.rejected_attestations:
        rej_summary = "; ".join(
            f"{r.issuer}/{r.predicate} ({r.reason})" for r in verdict.rejected_attestations
        )
        parts.append(f"rejected attestations: {rej_summary}")
    if not parts:
        return "Action rejected by Qadar ActionGuard"
    return f"Action rejected by Qadar ActionGuard — {' | '.join(parts)}"


class ProofRejectedError(PermissionError):
    """Raised when an :class:`ActionGuard` rejects a protected tool action."""

    def __init__(self, verdict: Verdict, message: str | None = None) -> None:
        self.verdict = verdict
        super().__init__(message if message is not None else _format_rejection_message(verdict))


_F = TypeVar("_F", bound=Callable[..., Any])


def _build_field_resolver(
    spec: Callable[..., str] | str,
    proof_arg: str,
) -> Callable[[tuple[Any, ...], dict[str, Any]], str]:
    if not callable(spec):
        static_val = str(spec)
        return lambda _args, _kwargs: static_val

    spec_sig = inspect.signature(spec)
    accepts_var_kw = any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in spec_sig.parameters.values()
    )
    accepts_proof = proof_arg in spec_sig.parameters or accepts_var_kw

    if accepts_proof:
        return lambda args, kwargs: str(spec(*args, **kwargs))

    def _filtered_resolver(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
        if proof_arg in kwargs:
            filtered_kwargs = {k: v for k, v in kwargs.items() if k != proof_arg}
            return str(spec(*args, **filtered_kwargs))
        return str(spec(*args, **kwargs))

    return _filtered_resolver


class AttestationIssuer:
    """Trusted upstream service holding an Ed25519 keypair to sign attestations."""

    def __init__(
        self,
        issuer_id: str,
        signing_key_hex: str,
        public_key_hex: str,
    ) -> None:
        if not issuer_id or not issuer_id.strip():
            raise ValueError("issuer_id must be a non-empty string")
        self.issuer_id = issuer_id
        self._signing_key_hex = signing_key_hex
        self.public_key_hex = public_key_hex

    @classmethod
    def generate(cls, issuer_id: str) -> AttestationIssuer:
        """Generate a fresh Ed25519 keypair via ``qadar_core.keygen``."""
        signing_key_hex, verifying_key_hex = qadar_core.keygen()
        return cls(
            issuer_id=issuer_id,
            signing_key_hex=signing_key_hex,
            public_key_hex=verifying_key_hex,
        )

    def attest(
        self,
        *,
        predicate: str,
        entity_key: str,
        state_hash: str = "",
        run_id: str = "",
        seq: int = 0,
        exp: int = 0,
        nonce: str = "",
        status: str = "ok",
        action_hash: str = "",
        aud: str = "",
        kid: str = "",
    ) -> dict[str, Any]:
        """Mint an Ed25519-signed capability attestation envelope."""
        payload: dict[str, Any] = {
            "action_hash": action_hash,
            "entity_key": entity_key,
            "exp": int(exp),
            "issuer": self.issuer_id,
            "nonce": nonce,
            "predicate": predicate,
            "run_id": run_id,
            "seq": int(seq),
            "state_hash": state_hash,
            "status": status,
        }
        if aud:
            payload["aud"] = str(aud)
        signed_json = qadar_core.sign_attestation_json(
            self._signing_key_hex,
            json.dumps(payload),
        )
        envelope: dict[str, Any] = json.loads(signed_json)
        if kid:
            envelope["kid"] = kid
        return envelope


class ProofBundle:
    """Container of signed capability attestations transported by an untrusted agent."""

    def __init__(
        self,
        attestations: Iterable[Mapping[str, Any]] | None = None,
    ) -> None:
        self.attestations: list[dict[str, Any]] = []
        if attestations is not None:
            for att in attestations:
                self.add(att)

    def add(self, attestation: Mapping[str, Any]) -> ProofBundle:
        """Append a signed attestation envelope to the bundle."""
        self.attestations.append(copy.deepcopy(dict(attestation)))
        return self

    def __len__(self) -> int:
        return len(self.attestations)

    def __iter__(self) -> Iterator[dict[str, Any]]:
        return iter(self.attestations)

    def to_json(self) -> str:
        """Serialize this proof bundle to compact JSON."""
        return json.dumps(
            {"attestations": self.attestations},
            separators=(",", ":"),
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, raw: str) -> ProofBundle:
        """Deserialize a proof bundle from JSON, failing closed on malformed input."""
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("ProofBundle JSON must be a non-empty string")
        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, TypeError) as exc:
            raise ValueError(f"Malformed ProofBundle JSON: {exc}") from exc

        if not isinstance(parsed, dict):
            raise ValueError(
                "Malformed ProofBundle JSON: expected a JSON object with an 'attestations' list"
            )
        attestations = parsed.get("attestations")
        if not isinstance(attestations, list):
            raise ValueError("Malformed ProofBundle JSON: 'attestations' must be a list")
        for idx, item in enumerate(attestations):
            if not isinstance(item, dict):
                raise ValueError(
                    f"Malformed ProofBundle JSON: attestation at index {idx} must be an object"
                )
        return cls(attestations)

    def to_header(self) -> str:
        """Encode this proof bundle as URL-safe base64 for an ``X-Qadar-Proof`` header."""
        raw_bytes = self.to_json().encode("utf-8")
        return base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")

    @classmethod
    def from_header(cls, header_val: str) -> ProofBundle:
        """Decode a :class:`ProofBundle` from an ``X-Qadar-Proof`` HTTP header.

        Accepts base64url-encoded JSON (from :meth:`to_header`) or compact JSON
        directly. Fails closed with :class:`ValueError` on corrupt or empty input.
        """
        if not isinstance(header_val, str) or not header_val.strip():
            raise ValueError("X-Qadar-Proof header must be a non-empty string")
        stripped = header_val.strip()
        if stripped.startswith("{"):
            return cls.from_json(stripped)

        padded = stripped + ("=" * (-len(stripped) % 4))
        try:
            standard_b64 = padded.replace("-", "+").replace("_", "/")
            decoded_bytes = base64.b64decode(standard_b64.encode("ascii"), validate=True)
            decoded_str = decoded_bytes.decode("utf-8")
        except (
            binascii.Error,
            UnicodeEncodeError,
            UnicodeDecodeError,
            ValueError,
        ) as exc:
            raise ValueError(f"Malformed X-Qadar-Proof header: {exc}") from exc
        return cls.from_json(decoded_str)


class ActionGuard:
    """Receiver-side zero-trust guard for Proof-Carrying Agent Actions.

    Pins trusted issuer Ed25519 public keys, enforces cross-call replay
    protection on ``(issuer, nonce)`` pairs, and delegates cryptographic and
    Past-Time FO-LTL verification directly to ``qadar_core.verify_action_json``.
    """

    def __init__(
        self,
        *,
        trusted_issuers: Mapping[str, str],
        rules: str | Path | list[dict[str, Any]],
        nonce_store: NonceStore | None = None,
        receiver_id: str = "",
        receiver_signing_key: str = "",
        webauthn_policy: WebAuthnPolicy | Mapping[str, Any] | None = None,
        expected_aud: str = "",
        max_ttl_secs: int | None = None,
        revoked_kids: Iterable[str] | None = None,
        oidc_policies: Mapping[str, GithubOidcPolicy | Mapping[str, Any]] | None = None,
        jwks_snapshots: Mapping[str, Mapping[str, Any]] | None = None,
        jwks_provider: JwksCache | Mapping[str, JwksCache] | None = None,
    ) -> None:
        if max_ttl_secs is not None and (
            isinstance(max_ttl_secs, bool) or not isinstance(max_ttl_secs, int) or max_ttl_secs < 0
        ):
            raise ValueError("max_ttl_secs must be None or a non-negative integer")
        self.trusted_issuers: dict[str, str] = {str(k): str(v) for k, v in trusted_issuers.items()}
        self.rules: list[dict[str, Any]] = resolve_rules(rules)
        self._nonce_store: NonceStore = (
            nonce_store if nonce_store is not None else InMemoryNonceStore()
        )
        self.receiver_id: str = str(receiver_id)
        self._receiver_signing_key: str = str(receiver_signing_key)
        self.webauthn_policy: dict[str, Any] | None = (
            None if webauthn_policy is None else coerce_webauthn_policy_dict(webauthn_policy)
        )
        self.expected_aud: str = str(expected_aud)
        self.max_ttl_secs: int | None = max_ttl_secs
        self.revoked_kids: set[str] = {
            str(k).strip() for k in (revoked_kids or ()) if str(k).strip()
        }
        self.oidc_policies: dict[str, dict[str, Any]] = {
            str(issuer): coerce_oidc_policy_dict(pol)
            for issuer, pol in (oidc_policies or {}).items()
        }
        self.jwks_snapshots: dict[str, dict[str, Any]] = {
            str(k): dict(v) for k, v in (jwks_snapshots or {}).items()
        }
        self._jwks_providers: dict[str, JwksCache] = {}
        if isinstance(jwks_provider, JwksCache):
            self._jwks_providers[jwks_provider.issuer] = jwks_provider
        elif isinstance(jwks_provider, Mapping):
            for key, cache in jwks_provider.items():
                if not isinstance(cache, JwksCache):
                    raise TypeError("jwks_provider mapping values must be JwksCache instances")
                self._jwks_providers[str(key)] = cache
        elif jwks_provider is not None:
            raise TypeError("jwks_provider must be a JwksCache, mapping, or None")
        self._last_key_set_seq: dict[str, int] = {}

    def apply_signed_key_set(
        self,
        signed_key_set: Mapping[str, Any],
        authority_pubkey_hex: str,
        *,
        now_epoch: int | None = None,
    ) -> tuple[bool, str | None]:
        """Verify and atomically apply an Ed25519-signed dynamic key-set & revocation update.

        Enforces strict Ed25519 verification (``verify_strict`` + ``is_weak()``),
        fail-closed expiry, and monotonic per-authority ``seq`` numbers so an
        older snapshot cannot roll back a newer revocation.
        """
        valid, err = verify_signed_key_set(
            signed_key_set,
            authority_pubkey_hex,
            now_epoch=now_epoch,
        )
        if not valid:
            return False, err

        payload = signed_key_set.get("payload")
        if not isinstance(payload, Mapping):
            return False, "signed key set missing payload object"
        authority_id = str(payload.get("issuer", ""))
        seq = int(payload.get("seq", 0))
        prev_seq = self._last_key_set_seq.get(authority_id)
        if prev_seq is not None and seq <= prev_seq:
            return False, f"stale signed key set seq={seq} <= last_applied={prev_seq}"

        raw_trusted = payload.get("trusted_issuers") or {}
        if isinstance(raw_trusted, Mapping):
            for k, v in raw_trusted.items():
                self.trusted_issuers[str(k)] = str(v)

        raw_revoked = payload.get("revoked_kids") or []
        if isinstance(raw_revoked, Sequence) and not isinstance(raw_revoked, (str, bytes)):
            for kid in raw_revoked:
                cleaned = str(kid).strip()
                if cleaned:
                    self.revoked_kids.add(cleaned)

        self._last_key_set_seq[authority_id] = seq
        return True, None

    @property
    def nonce_store(self) -> NonceStore:
        """Backing :class:`NonceStore` used for replay protection and receipt persistence."""
        return self._nonce_store

    @property
    def consumed_nonces(self) -> frozenset[tuple[str, str]]:
        """Read-only view of consumed ``(issuer, nonce)`` pairs."""
        return frozenset(self._nonce_store.all_active(0))

    def _mint_and_store_receipt(
        self,
        *,
        tool: str,
        entity_key: str,
        state_hash: str,
        action_hash: str,
        executed_at: int,
        attestations: list[dict[str, Any]],
        allowed: bool,
        violations: list[RuleViolation],
        rejected: list[RejectedAttestation],
        accepted_count: int,
    ) -> dict[str, Any]:
        canonical_bundle = json.dumps(
            {"attestations": attestations},
            separators=(",", ":"),
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
        proof_bundle_hash = hashlib.sha256(canonical_bundle).hexdigest()

        canonical_verdict = json.dumps(
            {
                "accepted_attestation_count": accepted_count,
                "allowed": allowed,
                "rejected_attestations": [
                    {
                        "index": r.index,
                        "issuer": r.issuer,
                        "nonce": r.nonce,
                        "predicate": r.predicate,
                        "reason": r.reason,
                    }
                    for r in rejected
                ],
                "violations": [
                    {
                        "entity_key": v.entity_key,
                        "message": v.message,
                        "rule_id": v.rule_id,
                        "seq": v.seq,
                        "violating_event_id": v.violating_event_id,
                        "witness_event_ids": list(v.witness_event_ids),
                    }
                    for v in violations
                ],
            },
            separators=(",", ":"),
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
        verdict_hash = hashlib.sha256(canonical_verdict).hexdigest()

        receipt_nonce = secrets.token_hex(16)
        receipt_payload = {
            "action_hash": action_hash,
            "allowed": allowed,
            "entity_key": entity_key,
            "executed_at": executed_at,
            "proof_bundle_hash": proof_bundle_hash,
            "receipt_nonce": receipt_nonce,
            "receiver_id": self.receiver_id,
            "state_hash": state_hash,
            "tool": tool,
            "verdict_hash": verdict_hash,
        }
        signed_json = qadar_core.sign_receipt_json(
            self._receiver_signing_key,
            json.dumps(receipt_payload, separators=(",", ":"), sort_keys=True),
        )
        signed_receipt: dict[str, Any] = json.loads(signed_json)
        self._nonce_store.store_receipt(receipt_nonce, signed_receipt, executed_at)
        return signed_receipt

    def verify(
        self,
        *,
        tool: str,
        entity_key: str,
        state_hash: str = "",
        proof: ProofBundle | Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
        now_epoch: int | None = None,
        run_id: str = "",
        event_id: str = "target_action",
        action_hash: str = "",
        context_events: Sequence[CanonicalEvent | Mapping[str, Any]] | None = None,
        webauthn_policy: WebAuthnPolicy | Mapping[str, Any] | None = None,
        expected_aud: str | None = None,
        max_ttl_secs: int | None = None,
        revoked_kids: Iterable[str] | None = None,
        jwks_snapshots: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> Verdict:
        """Verify a proposed side-effecting tool action against its proof bundle."""
        effective_now = int(time.time()) if now_epoch is None else int(now_epoch)

        if proof is None:
            attestations: list[dict[str, Any]] = []
        elif isinstance(proof, ProofBundle):
            attestations = list(proof.attestations)
        elif isinstance(proof, Mapping):
            raw_atts = proof.get("attestations")
            if not isinstance(raw_atts, list) or not all(
                isinstance(item, Mapping) for item in raw_atts
            ):
                raise ValueError(
                    "Malformed ProofBundle mapping: 'attestations' must be a list of objects"
                )
            attestations = [dict(item) for item in raw_atts]
        else:
            attestations = [dict(item) for item in proof]

        serialized_context: list[dict[str, Any]] = []
        if context_events:
            for ev in context_events:
                if isinstance(ev, CanonicalEvent):
                    serialized_context.append(ev.to_dict())
                else:
                    serialized_context.append(CanonicalEvent.from_dict(ev).to_dict())

        effective_webauthn_policy = (
            coerce_webauthn_policy_dict(webauthn_policy)
            if webauthn_policy is not None
            else self.webauthn_policy
        )
        effective_aud = self.expected_aud if expected_aud is None else str(expected_aud)
        effective_max_ttl = self.max_ttl_secs if max_ttl_secs is None else max_ttl_secs
        if effective_max_ttl is not None and (
            isinstance(effective_max_ttl, bool)
            or not isinstance(effective_max_ttl, int)
            or effective_max_ttl < 0
        ):
            raise ValueError("max_ttl_secs must be None or a non-negative integer")

        # O(k) bundle-only replay pre-check: inspect only (issuer, nonce) pairs
        # present in this ProofBundle rather than serializing the entire store.
        bundle_consumed_nonces: list[list[str]] = []
        checked_keys: set[tuple[str, str]] = set()
        for att in attestations:
            payload = att.get("payload")
            if isinstance(payload, Mapping):
                issuer = str(payload.get("issuer", ""))
                nonce = str(payload.get("nonce", ""))
                key = (issuer, nonce)
                if issuer and nonce and key not in checked_keys:
                    checked_keys.add(key)
                    if self._nonce_store.contains(issuer, nonce, effective_now):
                        bundle_consumed_nonces.append([issuer, nonce])

        request: dict[str, Any] = {
            "trusted_issuers": self.trusted_issuers,
            "attestations": attestations,
            "target_action": {
                "tool": tool,
                "entity_key": entity_key,
                "state_hash": state_hash,
                "run_id": run_id,
                "event_id": event_id,
                "action_hash": action_hash,
            },
            "rules": self.rules,
            "now_epoch": effective_now,
            "consumed_nonces": bundle_consumed_nonces,
            "context_events": serialized_context,
        }
        if effective_webauthn_policy is not None:
            request["webauthn_policy"] = effective_webauthn_policy
        if effective_aud:
            request["expected_aud"] = effective_aud
        if effective_max_ttl is not None:
            request["max_ttl_secs"] = effective_max_ttl

        effective_revoked = set(self.revoked_kids)
        if revoked_kids is not None:
            effective_revoked.update(str(k).strip() for k in revoked_kids if str(k).strip())
        if effective_revoked:
            request["revoked_kids"] = sorted(effective_revoked)

        if self.oidc_policies:
            request["oidc_policies"] = self.oidc_policies

        effective_jwks: dict[str, dict[str, Any]] = {
            k: dict(v) for k, v in self.jwks_snapshots.items()
        }
        if jwks_snapshots is not None:
            for k, v in jwks_snapshots.items():
                effective_jwks[str(k)] = dict(v)

        if self._jwks_providers and any(
            att.get("alg") == "github-oidc-rs256" for att in attestations
        ):
            oidc_kids_by_issuer: dict[str, str | None] = {}
            for att in attestations:
                if att.get("alg") != "github-oidc-rs256":
                    continue
                payload = att.get("payload")
                att_issuer = str(payload.get("issuer", "")) if isinstance(payload, Mapping) else ""
                raw_jwt = att.get("oidc_jwt")
                kid = extract_unverified_jwt_kid(raw_jwt) if isinstance(raw_jwt, str) else None
                if att_issuer in self._jwks_providers:
                    oidc_kids_by_issuer[att_issuer] = kid
                pol = self.oidc_policies.get(att_issuer)
                pol_iss = str(pol.get("expected_issuer", "")) if isinstance(pol, Mapping) else ""
                if pol_iss and pol_iss in self._jwks_providers:
                    oidc_kids_by_issuer[pol_iss] = kid
            for prov_key, cache in self._jwks_providers.items():
                req_kid = oidc_kids_by_issuer.get(prov_key)
                try:
                    effective_jwks[prov_key] = cache.get_snapshot(
                        now_epoch=effective_now,
                        required_kid=req_kid,
                    )
                except JwksFetchError:
                    # Fail-closed: never fall back to any stale snapshot on refresh error.
                    effective_jwks.pop(prov_key, None)

        if effective_jwks:
            request["jwks_snapshots"] = effective_jwks

        raw_outcome = qadar_core.verify_action_json(json.dumps(request))
        parsed = json.loads(raw_outcome)

        violations = [RuleViolation.from_core_dict(v) for v in parsed.get("violations", [])]
        rejected = [
            RejectedAttestation.from_core_dict(r) for r in parsed.get("rejected_attestations", [])
        ]
        allowed = bool(parsed["allowed"])
        accepted_count = int(parsed.get("accepted_attestation_count", 0))

        # Atomically record all accepted (issuer, nonce, exp) tuples as a single
        # all-or-nothing batch once the action is authorized. If a concurrent
        # thread or process already claimed any nonce in the bundle, roll back
        # cleanly without burning sibling nonces and reject fail-closed.
        if allowed:
            rejected_indices = {r.index for r in rejected}
            accepted_entries: list[tuple[int, str, str, str, int]] = []
            for idx, att in enumerate(attestations):
                if idx in rejected_indices:
                    continue
                payload = att.get("payload")
                if isinstance(payload, Mapping):
                    issuer = str(payload.get("issuer", ""))
                    nonce = str(payload.get("nonce", ""))
                    predicate = str(payload.get("predicate", ""))
                    exp = int(payload.get("exp", 0))
                    if issuer and nonce:
                        accepted_entries.append((idx, issuer, predicate, nonce, exp))

            race_rejected: list[RejectedAttestation] = []
            if accepted_entries:
                if hasattr(self._nonce_store, "record_batch"):
                    ok, conflict = self._nonce_store.record_batch(
                        [(iss, n, exp) for _, iss, _, n, exp in accepted_entries],
                        now_epoch=effective_now,
                    )
                    if not ok and conflict is not None:
                        c_issuer, c_nonce = conflict
                        matched = next(
                            (
                                (idx, pred)
                                for idx, iss, pred, n, _ in accepted_entries
                                if iss == c_issuer and n == c_nonce
                            ),
                            (0, ""),
                        )
                        race_rejected.append(
                            RejectedAttestation(
                                index=matched[0],
                                issuer=c_issuer,
                                predicate=matched[1],
                                nonce=c_nonce,
                                reason="replay_nonce",
                            )
                        )
                else:
                    for idx, issuer, predicate, nonce, exp in accepted_entries:
                        if not self._nonce_store.record(
                            issuer,
                            nonce,
                            exp,
                            now_epoch=effective_now,
                        ):
                            race_rejected.append(
                                RejectedAttestation(
                                    index=idx,
                                    issuer=issuer,
                                    predicate=predicate,
                                    nonce=nonce,
                                    reason="replay_nonce",
                                )
                            )
                            break

            if race_rejected:
                allowed = False
                rejected.extend(race_rejected)
                accepted_count = max(0, accepted_count - len(race_rejected))
                violations.append(
                    RuleViolation(
                        rule_id="replay_protection",
                        entity_key=entity_key,
                        violating_event_id=event_id,
                        seq=0,
                        message=(
                            "Concurrent replay detected while committing consumed nonces; "
                            "action rejected fail-closed"
                        ),
                        witness_event_ids=[f"att:{r.issuer}:{r.nonce}" for r in race_rejected],
                    )
                )

        receipt: dict[str, Any] | None = None
        if self._receiver_signing_key:
            receipt = self._mint_and_store_receipt(
                tool=tool,
                entity_key=entity_key,
                state_hash=state_hash,
                action_hash=action_hash,
                executed_at=effective_now,
                attestations=attestations,
                allowed=allowed,
                violations=violations,
                rejected=rejected,
                accepted_count=accepted_count,
            )

        return Verdict(
            allowed=allowed,
            violations=violations,
            rejected_attestations=rejected,
            accepted_attestation_count=accepted_count,
            receipt=receipt,
        )

    def require_proof(
        self,
        tool: str,
        entity: Callable[..., str] | str,
        state_hash: Callable[..., str] | str = "",
        action_hash: Callable[..., str] | str = "",
        proof_arg: str = "proof",
        now_epoch: Callable[[], int] | None = None,
    ) -> Callable[[_F], _F]:
        """Decorator enforcing proof-carrying verification before executing a tool.

        Works on both synchronous (``def``) and asynchronous (``async def``)
        functions. Extracts the proof from ``proof_arg`` (a :class:`ProofBundle`,
        serialized JSON/header ``str``, or ``None``) and verifies it via
        ``qadar_core`` before executing the wrapped callable. On missing,
        malformed, or rejected proofs, raises :class:`ProofRejectedError` and
        the wrapped callable never executes.
        """

        entity_resolver = _build_field_resolver(entity, proof_arg)
        state_hash_resolver = _build_field_resolver(state_hash, proof_arg)
        action_hash_resolver = _build_field_resolver(action_hash, proof_arg)

        def decorator(fn: _F) -> _F:
            sig = inspect.signature(fn)
            fn_accepts_proof = proof_arg in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )

            def _extract_and_verify(
                args: tuple[Any, ...], kwargs: dict[str, Any]
            ) -> dict[str, Any]:
                if proof_arg in kwargs:
                    raw_proof = kwargs[proof_arg]
                else:
                    try:
                        bound = sig.bind_partial(*args, **kwargs)
                        bound.apply_defaults()
                        raw_proof = bound.arguments.get(proof_arg, None)
                    except TypeError:
                        raw_proof = None

                if fn_accepts_proof:
                    call_kwargs = kwargs
                else:
                    call_kwargs = {k: v for k, v in kwargs.items() if k != proof_arg}

                resolved_entity = entity_resolver(args, kwargs)
                resolved_state_hash = state_hash_resolver(args, kwargs)
                resolved_action_hash = action_hash_resolver(args, kwargs)

                parsed_proof: ProofBundle | Sequence[Mapping[str, Any]] | None
                if raw_proof is None:
                    parsed_proof = None
                elif isinstance(raw_proof, ProofBundle):
                    parsed_proof = raw_proof
                elif isinstance(raw_proof, str):
                    try:
                        parsed_proof = ProofBundle.from_header(raw_proof)
                    except ValueError as exc:
                        raise ProofRejectedError(
                            Verdict(allowed=False),
                            f"Malformed proof bundle: {exc}",
                        ) from exc
                elif isinstance(raw_proof, Sequence) and not isinstance(
                    raw_proof, (bytes, bytearray)
                ):
                    if not all(isinstance(item, Mapping) for item in raw_proof):
                        raise ProofRejectedError(
                            Verdict(allowed=False),
                            "Malformed proof bundle: sequence elements must be mappings",
                        )
                    parsed_proof = raw_proof
                else:
                    raise ProofRejectedError(
                        Verdict(allowed=False),
                        f"Malformed proof bundle: unsupported type {type(raw_proof).__name__}",
                    )

                verdict = self.verify(
                    tool=tool,
                    entity_key=resolved_entity,
                    state_hash=resolved_state_hash,
                    action_hash=resolved_action_hash,
                    proof=parsed_proof,
                    now_epoch=now_epoch() if now_epoch is not None else None,
                )
                if not verdict.allowed:
                    raise ProofRejectedError(verdict)
                if raw_proof is None:
                    raise ProofRejectedError(
                        Verdict(allowed=False),
                        "Missing required proof bundle",
                    )
                return call_kwargs

            if inspect.iscoroutinefunction(fn):

                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    call_kwargs = _extract_and_verify(args, kwargs)
                    return await fn(*args, **call_kwargs)

                return async_wrapper  # type: ignore[return-value]

            @functools.wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                call_kwargs = _extract_and_verify(args, kwargs)
                return fn(*args, **call_kwargs)

            return sync_wrapper  # type: ignore[return-value]

        return decorator

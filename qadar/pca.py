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
import inspect
import json
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

import qadar_core

from qadar.checker import RuleViolation
from qadar.dsl import resolve_rules
from qadar.ir import CanonicalEvent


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


def _format_rejection_message(verdict: Verdict) -> str:
    parts: list[str] = []
    if verdict.violations:
        viol_summary = "; ".join(
            f"[{v.rule_id}] {v.message}" for v in verdict.violations
        )
        parts.append(f"violations: {viol_summary}")
    if verdict.rejected_attestations:
        rej_summary = "; ".join(
            f"{r.issuer}/{r.predicate} ({r.reason})"
            for r in verdict.rejected_attestations
        )
        parts.append(f"rejected attestations: {rej_summary}")
    if not parts:
        return "Action rejected by Qadar ActionGuard"
    return f"Action rejected by Qadar ActionGuard — {' | '.join(parts)}"


class ProofRejectedError(PermissionError):
    """Raised when an :class:`ActionGuard` rejects a protected tool action."""

    def __init__(self, verdict: Verdict, message: str | None = None) -> None:
        self.verdict = verdict
        super().__init__(
            message if message is not None else _format_rejection_message(verdict)
        )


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
        p.kind == inspect.Parameter.VAR_KEYWORD
        for p in spec_sig.parameters.values()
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
    ) -> dict[str, Any]:
        """Mint an Ed25519-signed capability attestation envelope."""
        payload = {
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
        signed_json = qadar_core.sign_attestation_json(
            self._signing_key_hex,
            json.dumps(payload),
        )
        envelope: dict[str, Any] = json.loads(signed_json)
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
            raise ValueError(
                "Malformed ProofBundle JSON: 'attestations' must be a list"
            )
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
            decoded_bytes = base64.b64decode(
                standard_b64.encode("ascii"), validate=True
            )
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
    ) -> None:
        self.trusted_issuers: dict[str, str] = {
            str(k): str(v) for k, v in trusted_issuers.items()
        }
        self.rules: list[dict[str, Any]] = resolve_rules(rules)
        self._consumed_nonces: set[tuple[str, str]] = set()

    @property
    def consumed_nonces(self) -> frozenset[tuple[str, str]]:
        """Read-only view of consumed ``(issuer, nonce)`` pairs."""
        return frozenset(self._consumed_nonces)

    def verify(
        self,
        *,
        tool: str,
        entity_key: str,
        state_hash: str = "",
        proof: ProofBundle | Sequence[Mapping[str, Any]] | None = None,
        now_epoch: int | None = None,
        run_id: str = "",
        event_id: str = "target_action",
        action_hash: str = "",
        context_events: Sequence[CanonicalEvent | Mapping[str, Any]] | None = None,
    ) -> Verdict:
        """Verify a proposed side-effecting tool action against its proof bundle."""
        effective_now = int(time.time()) if now_epoch is None else int(now_epoch)

        if proof is None:
            attestations: list[dict[str, Any]] = []
        elif isinstance(proof, ProofBundle):
            attestations = list(proof.attestations)
        else:
            attestations = [dict(item) for item in proof]

        serialized_context: list[dict[str, Any]] = []
        if context_events:
            for ev in context_events:
                if isinstance(ev, CanonicalEvent):
                    serialized_context.append(ev.to_dict())
                else:
                    serialized_context.append(CanonicalEvent.from_dict(ev).to_dict())

        request = {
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
            "consumed_nonces": [
                [issuer, nonce] for issuer, nonce in sorted(self._consumed_nonces)
            ],
            "context_events": serialized_context,
        }

        raw_outcome = qadar_core.verify_action_json(json.dumps(request))
        parsed = json.loads(raw_outcome)

        violations = [
            RuleViolation.from_core_dict(v) for v in parsed.get("violations", [])
        ]
        rejected = [
            RejectedAttestation.from_core_dict(r)
            for r in parsed.get("rejected_attestations", [])
        ]
        allowed = bool(parsed["allowed"])
        accepted_count = int(parsed.get("accepted_attestation_count", 0))

        # Consume all accepted (issuer, nonce) pairs once the action is authorized
        # so the same attestations can never be replayed on a subsequent call.
        if allowed:
            rejected_indices = {r.index for r in rejected}
            for idx, att in enumerate(attestations):
                if idx in rejected_indices:
                    continue
                payload = att.get("payload")
                if isinstance(payload, Mapping):
                    issuer = str(payload.get("issuer", ""))
                    nonce = str(payload.get("nonce", ""))
                    if issuer and nonce:
                        self._consumed_nonces.add((issuer, nonce))

        return Verdict(
            allowed=allowed,
            violations=violations,
            rejected_attestations=rejected,
            accepted_attestation_count=accepted_count,
        )

    def require_proof(
        self,
        tool: str,
        entity: Callable[..., str] | str,
        state_hash: Callable[..., str] | str = "",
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

        def decorator(fn: _F) -> _F:
            sig = inspect.signature(fn)
            fn_accepts_proof = proof_arg in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD
                for p in sig.parameters.values()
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

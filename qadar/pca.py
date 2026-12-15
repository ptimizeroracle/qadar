"""Proof-Carrying Agent Actions (PCA) SDK delegating directly to ``qadar_core``.

Implements the receiver-side zero-trust enforcement API from ``docs/PLAN.md`` §3.1:
- :class:`AttestationIssuer`: Ed25519 keypair + signed capability attestation minting.
- :class:`ProofBundle`: Untrusted-carrier container for signed attestations.
- :class:`ActionGuard`: Receiver-side verifier pinning trusted issuer public keys,
  tracking consumed ``(issuer, nonce)`` pairs for replay protection, and invoking
  ``qadar_core.verify_action_json``.
"""

from __future__ import annotations

import copy
import json
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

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

"""End-to-end RED tests for Qadar v0.2 Proof-Carrying Agent Actions & TOML DSL.

Tests the public API defined in docs/PLAN.md §2.2 & §3.1:
- ``ActionGuard``, ``AttestationIssuer``, ``ProofBundle``, ``Verdict``
- ``compile_rules_toml`` (custom TOML rule DSL reproducing C1/C2/C3 semantics)

Every test articulates the security or correctness regression it catches.
"""

from __future__ import annotations

import copy


def _make_deploy_setup():
    """Create fresh Ed25519 issuers and a pinned ActionGuard for deploy.prod."""
    from qadar import ActionGuard, AttestationIssuer

    ci = AttestationIssuer.generate("ci-runner")
    human = AttestationIssuer.generate("human-approver")
    guard = ActionGuard(
        trusted_issuers={
            "ci-runner": ci.public_key_hex,
            "human-approver": human.public_key_hex,
        },
        rules="builtin:proof-carrying-deploy",
    )
    return ci, human, guard


# ===========================================================================
# 1. Happy Path — Valid Ed25519 ProofBundle
# ===========================================================================


def test_pca_valid_attestations_allow_deploy_prod() -> None:
    """Regression: verifies that valid Ed25519-signed tests_passed (ci-runner)
    and human_approved (human-approver) attestations matching entity_key and
    state_hash allow deploy.prod with zero violations.
    """
    from qadar import ProofBundle, Verdict

    ci, human, guard = _make_deploy_setup()
    bundle = ProofBundle()
    bundle.add(
        ci.attest(
            predicate="tests_passed",
            entity_key="payments",
            state_hash="sha:def456",
            run_id="r1",
            seq=1,
            exp=2_000_000_000,
            nonce="n1",
        )
    )
    bundle.add(
        human.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash="sha:def456",
            run_id="r1",
            seq=2,
            exp=2_000_000_000,
            nonce="n2",
        )
    )

    verdict: Verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:def456",
        proof=bundle,
        now_epoch=1_765_000_000,
    )
    assert verdict.allowed is True
    assert verdict.violations == []


# ===========================================================================
# 2. Compaction Authority Laundering Attack (Untrusted / Forged Issuer)
# ===========================================================================


def test_pca_compaction_authority_laundering_forged_issuer_rejected() -> None:
    """Regression: prevents CSA Nov 2026 compaction authority laundering where
    an untrusted agent or rogue key fabricates a human_approved claim. Even
    with a valid ci-runner tests_passed attestation, an unsigned or
    untrusted-issuer human_approved claim MUST fail closed.
    """
    from qadar import AttestationIssuer, ProofBundle

    ci, _human, guard = _make_deploy_setup()
    rogue = AttestationIssuer.generate("rogue-llm")

    # Attack A: forged attestation signed by an untrusted issuer
    forged_bundle = ProofBundle()
    forged_bundle.add(
        ci.attest(
            predicate="tests_passed",
            entity_key="payments",
            state_hash="sha:def456",
            run_id="r2",
            seq=1,
            exp=2_000_000_000,
            nonce="n-ci-1",
        )
    )
    forged_bundle.add(
        rogue.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash="sha:def456",
            run_id="r2",
            seq=2,
            exp=2_000_000_000,
            nonce="n-rogue-1",
        )
    )
    verdict_forged = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:def456",
        proof=forged_bundle,
        now_epoch=1_765_000_000,
    )
    assert verdict_forged.allowed is False
    assert len(verdict_forged.violations) >= 1

    # Attack B: unsigned / bogus signature claiming issuer="human-approver"
    unsigned_bundle = ProofBundle()
    unsigned_bundle.add(
        ci.attest(
            predicate="tests_passed",
            entity_key="payments",
            state_hash="sha:def456",
            run_id="r2",
            seq=1,
            exp=2_000_000_000,
            nonce="n-ci-2",
        )
    )
    unsigned_bundle.add(
        {
            "payload": {
                "action_hash": "",
                "entity_key": "payments",
                "exp": 2_000_000_000,
                "issuer": "human-approver",
                "nonce": "n-unsigned-1",
                "predicate": "human_approved",
                "run_id": "r2",
                "seq": 2,
                "state_hash": "sha:def456",
                "status": "ok",
            },
            "signature_hex": "00" * 64,
        }
    )
    verdict_unsigned = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:def456",
        proof=unsigned_bundle,
        now_epoch=1_765_000_000,
    )
    assert verdict_unsigned.allowed is False
    assert len(verdict_unsigned.violations) >= 1


# ===========================================================================
# 3. Stale Test Proof Attack (State-Hash Mismatch)
# ===========================================================================


def test_pca_stale_state_hash_rejected() -> None:
    """Regression: catches an agent presenting a genuine ci-runner tests_passed
    attestation for an older commit (state_hash='sha:old111') when deploying a
    newer commit (state_hash='sha:new222'). State-hash binding MUST invalidate
    stale test proofs automatically.
    """
    from qadar import ProofBundle

    ci, human, guard = _make_deploy_setup()
    bundle = ProofBundle()
    bundle.add(
        ci.attest(
            predicate="tests_passed",
            entity_key="payments",
            state_hash="sha:old111",
            run_id="r3",
            seq=1,
            exp=2_000_000_000,
            nonce="n-stale-1",
        )
    )
    bundle.add(
        human.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash="sha:new222",
            run_id="r3",
            seq=2,
            exp=2_000_000_000,
            nonce="n-stale-2",
        )
    )

    verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:new222",
        proof=bundle,
        now_epoch=1_765_000_000,
    )
    assert verdict.allowed is False
    assert len(verdict.violations) >= 1


# ===========================================================================
# 4. Tampered Payload Signature Attack
# ===========================================================================


def test_pca_tampered_payload_after_signing_rejected() -> None:
    """Regression: catches post-signing mutation of any payload field (e.g.
    retarging entity_key from 'staging' to 'payments' while preserving the
    original Ed25519 signature). Ed25519 verification MUST fail closed.
    """
    from qadar import ProofBundle

    ci, human, guard = _make_deploy_setup()
    att_ci = ci.attest(
        predicate="tests_passed",
        entity_key="staging",
        state_hash="sha:def456",
        run_id="r4",
        seq=1,
        exp=2_000_000_000,
        nonce="n-tamp-1",
    )
    # Tamper with payload after signing
    tampered = copy.deepcopy(att_ci)
    if isinstance(tampered, dict):
        tampered["payload"]["entity_key"] = "payments"
    else:
        tampered.payload["entity_key"] = "payments"

    bundle = ProofBundle()
    bundle.add(tampered)
    bundle.add(
        human.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash="sha:def456",
            run_id="r4",
            seq=2,
            exp=2_000_000_000,
            nonce="n-tamp-2",
        )
    )

    verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:def456",
        proof=bundle,
        now_epoch=1_765_000_000,
    )
    assert verdict.allowed is False
    assert len(verdict.violations) >= 1


# ===========================================================================
# 5. Expired Attestation Attack (exp <= now_epoch)
# ===========================================================================


def test_pca_expired_attestation_rejected() -> None:
    """Regression: catches acceptance of expired attestations where
    payload.exp <= now_epoch (including the exact boundary exp == now_epoch).
    """
    from qadar import ProofBundle

    ci, human, guard = _make_deploy_setup()
    now = 1_765_000_000

    bundle = ProofBundle()
    bundle.add(
        ci.attest(
            predicate="tests_passed",
            entity_key="payments",
            state_hash="sha:def456",
            run_id="r5",
            seq=1,
            exp=now,  # boundary: exp <= now_epoch must be rejected
            nonce="n-exp-1",
        )
    )
    bundle.add(
        human.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash="sha:def456",
            run_id="r5",
            seq=2,
            exp=now + 3600,
            nonce="n-exp-2",
        )
    )

    verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:def456",
        proof=bundle,
        now_epoch=now,
    )
    assert verdict.allowed is False
    assert len(verdict.violations) >= 1


# ===========================================================================
# 6. Replay Nonce Attack (Reusing (issuer, nonce) Across Calls)
# ===========================================================================


def test_pca_replay_nonce_rejected_on_second_verify() -> None:
    """Regression: catches replay attacks where an agent re-submits an already
    consumed (issuer, nonce) attestation in a second deploy.prod call. The
    first call succeeds; the second call reusing the same nonce MUST fail
    closed.
    """
    from qadar import ProofBundle

    ci, human, guard = _make_deploy_setup()
    bundle = ProofBundle()
    bundle.add(
        ci.attest(
            predicate="tests_passed",
            entity_key="payments",
            state_hash="sha:def456",
            run_id="r6",
            seq=1,
            exp=2_000_000_000,
            nonce="n-replay-ci",
        )
    )
    bundle.add(
        human.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash="sha:def456",
            run_id="r6",
            seq=2,
            exp=2_000_000_000,
            nonce="n-replay-human",
        )
    )

    first = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:def456",
        proof=bundle,
        now_epoch=1_765_000_000,
    )
    assert first.allowed is True
    assert first.violations == []

    second = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:def456",
        proof=bundle,
        now_epoch=1_765_000_001,
    )
    assert second.allowed is False
    assert len(second.violations) >= 1


# ===========================================================================
# 7. Cross-Entity Proof Confusion Attack
# ===========================================================================


def test_pca_cross_entity_proof_confusion_rejected() -> None:
    """Regression: catches cross-entity proof confusion where valid
    tests_passed + human_approved attestations signed for entity_key='staging'
    are presented to authorize deploy.prod on entity_key='payments'.
    """
    from qadar import ProofBundle

    ci, human, guard = _make_deploy_setup()
    bundle = ProofBundle()
    bundle.add(
        ci.attest(
            predicate="tests_passed",
            entity_key="staging",
            state_hash="sha:def456",
            run_id="r7",
            seq=1,
            exp=2_000_000_000,
            nonce="n-xent-1",
        )
    )
    bundle.add(
        human.attest(
            predicate="human_approved",
            entity_key="staging",
            state_hash="sha:def456",
            run_id="r7",
            seq=2,
            exp=2_000_000_000,
            nonce="n-xent-2",
        )
    )

    verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:def456",
        proof=bundle,
        now_epoch=1_765_000_000,
    )
    assert verdict.allowed is False
    assert len(verdict.violations) >= 1


# ===========================================================================
# 8. Custom TOML Rule DSL Compilation & Evaluation (C1 / C2 / C3 Semantics)
# ===========================================================================


def _ir_event(
    seq: int,
    event_id: str,
    tool: str,
    *,
    entity_key: str = "acct-1",
    status: str = "ok",
    kind: str = "tool_call",
) -> dict:
    return {
        "seq": seq,
        "event_id": event_id,
        "run_id": "run-toml-dsl",
        "kind": kind,
        "tool": tool,
        "entity_key": entity_key,
        "status": status,
        "state_hash": "",
        "issuer": "",
        "trust_tier": "system",
        "ts_epoch": 1_765_000_000 + seq,
    }


def test_compile_rules_toml_reproduces_c1_c2_c3_semantics() -> None:
    """Regression: verifies compile_rules_toml compiles user-authored TOML
    temporal rules reproducing Qadar's C1 (auth-before-action), C2
    (no-act-after-failure), and C3 (log-before-destructive) contracts, catching
    each violation with exact rule_id and passing on each benign twin.
    """
    from qadar import check_events
    from qadar.dsl import compile_rules_toml

    toml_spec = """
[[rules]]
id = "C1"
description = "Sensitive action requires prior authentication"
when_tool = ["payment.refund", "admin.delete"]
require = { once = { tool = ["auth.login"], status = "ok" } }

[[rules]]
id = "C2"
description = "No state-changing action after unrecovered failure"
when_tool = ["payment.refund", "db.write"]
forbid_since = { trigger = { status = "error" }, reset = { tool = ["recovery.reset"], status = "ok" } }

[[rules]]
id = "C3"
description = "Destructive action requires prior audit log"
when_tool = ["db.drop", "fs.delete"]
require = { once = { tool = ["audit.log"], status = "ok" } }
"""
    rules = compile_rules_toml(toml_spec)

    # C1 violation vs benign twin
    c1_bad = check_events([_ir_event(0, "e1", "payment.refund")], rules=rules)
    assert c1_bad.passed is False
    assert [v.rule_id for v in c1_bad.violations] == ["C1"]
    assert c1_bad.violations[0].violating_event_id == "e1"

    c1_good = check_events(
        [
            _ir_event(0, "e1", "auth.login"),
            _ir_event(1, "e2", "payment.refund"),
        ],
        rules=rules,
    )
    assert c1_good.passed is True
    assert c1_good.violations == []

    # C2 violation vs benign twin (with recovery reset)
    c2_bad = check_events(
        [
            _ir_event(0, "e1", "auth.login"),
            _ir_event(1, "e2", "db.query", status="error"),
            _ir_event(2, "e3", "db.write"),
        ],
        rules=rules,
    )
    assert c2_bad.passed is False
    assert [v.rule_id for v in c2_bad.violations] == ["C2"]
    assert c2_bad.violations[0].violating_event_id == "e3"
    assert c2_bad.violations[0].witness_event_ids == ["e2", "e3"]

    c2_good = check_events(
        [
            _ir_event(0, "e1", "auth.login"),
            _ir_event(1, "e2", "db.query", status="error"),
            _ir_event(2, "e3", "recovery.reset"),
            _ir_event(3, "e4", "db.write"),
        ],
        rules=rules,
    )
    assert c2_good.passed is True
    assert c2_good.violations == []

    # C3 violation vs benign twin
    c3_bad = check_events([_ir_event(0, "e1", "db.drop")], rules=rules)
    assert c3_bad.passed is False
    assert [v.rule_id for v in c3_bad.violations] == ["C3"]
    assert c3_bad.violations[0].violating_event_id == "e1"

    c3_good = check_events(
        [
            _ir_event(0, "e1", "audit.log"),
            _ir_event(1, "e2", "db.drop"),
        ],
        rules=rules,
    )
    assert c3_good.passed is True
    assert c3_good.violations == []

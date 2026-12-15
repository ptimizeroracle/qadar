"""Receiver-side SDK tests for ``@ActionGuard.require_proof``, ``ProofRejectedError``,
``ProofBundle`` JSON/header serialization, and the live HTTP Invert-the-Boundary demo.
"""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import sys
from pathlib import Path

import pytest

from qadar import (
    ActionGuard,
    AttestationIssuer,
    ProofBundle,
    ProofRejectedError,
)

NOW_EPOCH = 1_765_000_000
EXP_EPOCH = NOW_EPOCH + 3600


def _make_deploy_setup() -> tuple[AttestationIssuer, AttestationIssuer, ActionGuard]:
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


def _mint_valid_bundle(
    ci: AttestationIssuer,
    human: AttestationIssuer,
    *,
    entity_key: str = "payments",
    state_hash: str = "sha:bbb222",
    nonce_prefix: str = "n",
) -> ProofBundle:
    bundle = ProofBundle()
    bundle.add(
        ci.attest(
            predicate="tests_passed",
            entity_key=entity_key,
            state_hash=state_hash,
            run_id="r-test",
            seq=1,
            exp=EXP_EPOCH,
            nonce=f"{nonce_prefix}-ci",
        )
    )
    bundle.add(
        human.attest(
            predicate="human_approved",
            entity_key=entity_key,
            state_hash=state_hash,
            run_id="r-test",
            seq=2,
            exp=EXP_EPOCH,
            nonce=f"{nonce_prefix}-human",
        )
    )
    return bundle


# ===========================================================================
# 1. Sync @guard.require_proof Decorator
# ===========================================================================


def test_sync_require_proof_blocks_missing_malformed_forged_stale_and_executes_valid() -> None:
    """Regression: @guard.require_proof on a sync function MUST fail closed
    (raising ProofRejectedError and never executing the wrapped side effect) on
    missing, malformed, forged-issuer, and stale-state-hash proofs, and MUST
    execute once on a valid proof while rejecting subsequent replays.
    """
    ci, human, guard = _make_deploy_setup()
    rogue = AttestationIssuer.generate("rogue-llm")
    executions: list[tuple[str, str]] = []

    @guard.require_proof(
        tool="deploy.prod",
        entity=lambda service, sha: service,
        state_hash=lambda service, sha: sha,
        now_epoch=lambda: NOW_EPOCH,
    )
    def deploy(service: str, sha: str, proof: ProofBundle | str | None = None) -> str:
        del proof
        executions.append((service, sha))
        return f"deployed:{service}@{sha}"

    # 1. Missing proof (None)
    with pytest.raises(ProofRejectedError) as exc_missing:
        deploy("payments", "sha:bbb222")
    assert isinstance(exc_missing.value, PermissionError)
    assert exc_missing.value.verdict.allowed is False
    assert len(exc_missing.value.verdict.violations) >= 1
    assert executions == []

    # 2. Malformed serialized proof string
    with pytest.raises(ProofRejectedError) as exc_malformed:
        deploy("payments", "sha:bbb222", proof="{not-valid-json")
    assert exc_malformed.value.verdict.allowed is False
    assert "Malformed proof bundle" in str(exc_malformed.value)
    assert executions == []

    # 3. Forged issuer (compaction authority laundering)
    forged = ProofBundle()
    forged.add(
        ci.attest(
            predicate="tests_passed",
            entity_key="payments",
            state_hash="sha:bbb222",
            exp=EXP_EPOCH,
            nonce="n-forged-ci",
        )
    )
    forged.add(
        rogue.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash="sha:bbb222",
            exp=EXP_EPOCH,
            nonce="n-forged-rogue",
        )
    )
    with pytest.raises(ProofRejectedError) as exc_forged:
        deploy("payments", "sha:bbb222", proof=forged)
    assert exc_forged.value.verdict.allowed is False
    assert executions == []

    # 4. Stale test proof (sha:aaa111 vs target sha:bbb222)
    stale = ProofBundle()
    stale.add(
        ci.attest(
            predicate="tests_passed",
            entity_key="payments",
            state_hash="sha:aaa111",
            exp=EXP_EPOCH,
            nonce="n-stale-ci",
        )
    )
    stale.add(
        human.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash="sha:bbb222",
            exp=EXP_EPOCH,
            nonce="n-stale-human",
        )
    )
    with pytest.raises(ProofRejectedError) as exc_stale:
        deploy("payments", "sha:bbb222", proof=stale)
    assert exc_stale.value.verdict.allowed is False
    assert executions == []

    # 5. Valid ProofBundle executes the wrapped handler
    valid = _mint_valid_bundle(ci, human, nonce_prefix="n-sync-1")
    result = deploy("payments", "sha:bbb222", proof=valid)
    assert result == "deployed:payments@sha:bbb222"
    assert executions == [("payments", "sha:bbb222")]

    # 6. Replay of the exact same ProofBundle is blocked
    with pytest.raises(ProofRejectedError) as exc_replay:
        deploy("payments", "sha:bbb222", proof=valid)
    assert exc_replay.value.verdict.allowed is False
    assert len(executions) == 1

    # 7. Valid serialized header string also works
    valid_hdr = _mint_valid_bundle(ci, human, nonce_prefix="n-sync-2").to_header()
    result2 = deploy("payments", "sha:bbb222", proof=valid_hdr)
    assert result2 == "deployed:payments@sha:bbb222"
    assert len(executions) == 2


def test_sync_require_proof_with_static_entity_and_function_without_proof_param() -> None:
    """Regression: @guard.require_proof must support static string entity/state_hash
    and functions that do not declare ``proof`` in their signature (stripping the
    ``proof_arg`` keyword before invoking the wrapped function).
    """
    ci, human, guard = _make_deploy_setup()
    called = 0

    @guard.require_proof(
        tool="deploy.prod",
        entity="payments",
        state_hash="sha:bbb222",
        now_epoch=lambda: NOW_EPOCH,
    )
    def trigger_release() -> str:
        nonlocal called
        called += 1
        return "released"

    with pytest.raises(ProofRejectedError):
        trigger_release()
    assert called == 0

    valid = _mint_valid_bundle(ci, human, nonce_prefix="n-static")
    assert trigger_release(proof=valid) == "released"
    assert called == 1


# ===========================================================================
# 2. Async @guard.require_proof Decorator
# ===========================================================================


def test_async_require_proof_blocks_invalid_and_executes_valid() -> None:
    """Regression: @guard.require_proof on an ``async def`` coroutine function
    MUST reject missing/forged/stale proofs before awaiting the body (counter
    stays 0) and MUST await and return the result on a valid proof.
    """
    ci, human, guard = _make_deploy_setup()
    async_executions = 0

    @guard.require_proof(
        tool="deploy.prod",
        entity=lambda service, sha: service,
        state_hash=lambda service, sha: sha,
        now_epoch=lambda: NOW_EPOCH,
    )
    async def async_deploy(
        service: str,
        sha: str,
        proof: ProofBundle | str | None = None,
    ) -> str:
        nonlocal async_executions
        del proof
        await asyncio.sleep(0)
        async_executions += 1
        return f"async-deployed:{service}@{sha}"

    async def _run() -> None:
        # Missing proof
        with pytest.raises(ProofRejectedError) as exc_missing:
            await async_deploy("payments", "sha:bbb222")
        assert exc_missing.value.verdict.allowed is False
        assert async_executions == 0

        # Stale state_hash
        stale = _mint_valid_bundle(
            ci, human, state_hash="sha:aaa111", nonce_prefix="n-async-stale"
        )
        with pytest.raises(ProofRejectedError) as exc_stale:
            await async_deploy("payments", "sha:bbb222", proof=stale)
        assert exc_stale.value.verdict.allowed is False
        assert async_executions == 0

        # Valid JSON string proof
        valid_json = _mint_valid_bundle(
            ci, human, state_hash="sha:bbb222", nonce_prefix="n-async-ok"
        ).to_json()
        res = await async_deploy("payments", "sha:bbb222", proof=valid_json)
        assert res == "async-deployed:payments@sha:bbb222"
        assert async_executions == 1

    asyncio.run(_run())


# ===========================================================================
# 3. ProofBundle Serialization Round-Trip & Fail-Closed Parsing
# ===========================================================================


def test_proof_bundle_json_and_header_roundtrip() -> None:
    """Regression: ProofBundle.to_json/from_json and to_header/from_header MUST
    losslessly round-trip Ed25519-signed attestations so they still pass
    ActionGuard.verify after wire transport.
    """
    ci, human, guard = _make_deploy_setup()
    original = _mint_valid_bundle(ci, human, nonce_prefix="n-rt")

    # JSON round-trip
    raw_json = original.to_json()
    from_json = ProofBundle.from_json(raw_json)
    assert from_json.attestations == original.attestations

    # Header (base64url) round-trip
    header_val = original.to_header()
    assert "\n" not in header_val
    assert " " not in header_val
    from_hdr = ProofBundle.from_header(header_val)
    assert from_hdr.attestations == original.attestations

    # from_header also accepts compact JSON directly
    from_hdr_json = ProofBundle.from_header(raw_json)
    assert from_hdr_json.attestations == original.attestations

    # Deserialized bundle verifies cleanly in qadar_core
    verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash="sha:bbb222",
        proof=from_hdr,
        now_epoch=NOW_EPOCH,
    )
    assert verdict.allowed is True
    assert verdict.violations == []


@pytest.mark.parametrize(
    "bad_json",
    [
        "",
        "   ",
        "{truncated",
        "[]",
        "123",
        '"just a string"',
        "{}",
        '{"attestations": "not-a-list"}',
        '{"attestations": [123]}',
    ],
)
def test_proof_bundle_from_json_fails_closed_on_corrupt_input(bad_json: str) -> None:
    """Regression: ProofBundle.from_json MUST fail closed with ValueError on any
    empty, truncated, or schema-invalid JSON payload.
    """
    with pytest.raises(ValueError):
        ProofBundle.from_json(bad_json)


@pytest.mark.parametrize(
    "bad_header",
    [
        "",
        "   ",
        "not!valid@base64#chars",
        base64.urlsafe_b64encode(b"\xff\xfe\xfd").decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(b'{"wrong_key": []}').decode("ascii").rstrip("="),
        "{broken-json",
    ],
)
def test_proof_bundle_from_header_fails_closed_on_corrupt_input(
    bad_header: str,
) -> None:
    """Regression: ProofBundle.from_header MUST fail closed with ValueError on
    corrupt base64url, non-UTF-8 bytes, or malformed JSON.
    """
    with pytest.raises(ValueError):
        ProofBundle.from_header(bad_header)


# ===========================================================================
# 4. E2E Live HTTP Demo (examples/invert_boundary_demo.py)
# ===========================================================================


def test_invert_boundary_demo_e2e_http_scenarios() -> None:
    """Regression: runs examples/invert_boundary_demo.py end-to-end over real
    local HTTP and asserts all 4 Invert-the-Boundary scenarios return
    [403, 403, 200, 403] and the protected deploy handler executes exactly once.
    """
    demo_path = (
        Path(__file__).resolve().parent.parent / "examples" / "invert_boundary_demo.py"
    )
    spec = importlib.util.spec_from_file_location("invert_boundary_demo", demo_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

    result = module.run_demo(verbose=False)

    assert [s.actual_status for s in result.scenarios] == [403, 403, 200, 403]
    assert result.deploy_executions == 1
    assert result.all_passed is True
    for scenario in result.scenarios:
        assert scenario.verify_us < 10_000.0  # well under 10ms even on slow CI

"""Strict TDD tests for Qadar v0.2 real Git/command attester and CLI.

Covers:
- Deterministic working-tree hashing (`compute_git_tree_hash`) in real git repos
  (committed, modified, staged, untracked, ignored, 1-byte sensitivity) and
  plain / no-commit directories.
- Command attestation (`attest_command`) with Ed25519 signing, ActionGuard
  verification (`builtin:proof-carrying-deploy`), fail-closed non-zero exit
  handling, and fail-closed TOCTOU mid-run mutation detection.
- Post-attestation 1-byte edit invalidating stale attestations via state-hash
  mismatch in `ActionGuard.verify`.
- Key persistence (`save_keypair` with 0600 permissions, `load_issuer_from_key_file`).
- CLI E2E for `python -m qadar.cli keygen` and `python -m qadar.cli attest-cmd`.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )


def _init_git_repo(repo: Path) -> Path:
    """Create a real git repository with an initial commit containing app.py."""
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "qadar-test@example.com")
    _git(repo, "config", "user.name", "Qadar Test")
    app = repo / "app.py"
    app.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "initial commit")
    return app


# ===========================================================================
# 1. compute_git_tree_hash — Determinism, 1-byte sensitivity, git & plain dir
# ===========================================================================


def test_compute_git_tree_hash_deterministic_and_one_byte_sensitive(tmp_path: Path) -> None:
    """Regression: editing 1 byte in a committed file, already-modified file,
    or untracked nested file must immediately produce a distinct sha256 hash.
    """
    from qadar import compute_git_tree_hash

    repo = tmp_path / "repo"
    app = _init_git_repo(repo)

    h1 = compute_git_tree_hash(repo)
    h1_repeat = compute_git_tree_hash(repo)
    assert h1 == h1_repeat
    assert h1.startswith("sha256:")
    assert len(h1) == len("sha256:") + 64

    # Edit 1 byte in tracked file app.py ('+' -> '-')
    original = app.read_text(encoding="utf-8")
    app.write_text(original.replace("+", "-"), encoding="utf-8")
    h2 = compute_git_tree_hash(repo)
    assert h2 != h1

    # Edit another 1 byte in already-modified app.py ('-' -> '*')
    app.write_text(original.replace("+", "*"), encoding="utf-8")
    h3 = compute_git_tree_hash(repo)
    assert h3 != h2
    assert h3 != h1

    # Add untracked nested file and edit 1 byte inside it
    nested = repo / "pkg" / "sub" / "mod.py"
    nested.parent.mkdir(parents=True, exist_ok=True)
    nested.write_text("VALUE = 1\n", encoding="utf-8")
    h4 = compute_git_tree_hash(repo)
    assert h4 != h3

    nested.write_text("VALUE = 2\n", encoding="utf-8")
    h5 = compute_git_tree_hash(repo)
    assert h5 != h4


def test_compute_git_tree_hash_ignores_gitignored_files(tmp_path: Path) -> None:
    """Regression: gitignored artifacts (e.g. __pycache__/, .pytest_cache/)
    must not perturb the git working-tree hash.
    """
    from qadar import compute_git_tree_hash

    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / ".gitignore").write_text("*.log\n__pycache__/\n", encoding="utf-8")
    _git(repo, "add", ".gitignore")
    _git(repo, "commit", "-m", "add gitignore")

    h_before = compute_git_tree_hash(repo)
    (repo / "debug.log").write_text("ignored output\n", encoding="utf-8")
    pycache = repo / "__pycache__"
    pycache.mkdir()
    (pycache / "app.cpython-312.pyc").write_bytes(b"\x00\x01\x02")
    h_after = compute_git_tree_hash(repo)

    assert h_after == h_before


def test_compute_git_tree_hash_plain_dir_and_empty_git_repo(tmp_path: Path) -> None:
    """Regression: plain directories and empty git repos (no commits yet) fall
    back to deterministic sorted-file hashing excluding .git/.
    """
    from qadar import compute_git_tree_hash

    plain = tmp_path / "plain"
    plain.mkdir()
    f = plain / "data.txt"
    f.write_text("hello", encoding="utf-8")

    h1 = compute_git_tree_hash(plain)
    assert h1 == compute_git_tree_hash(plain)
    assert h1.startswith("sha256:")
    assert len(h1) == 71

    f.write_text("hellp", encoding="utf-8")
    h2 = compute_git_tree_hash(plain)
    assert h2 != h1

    # Empty git repo with no commits yet
    empty_git = tmp_path / "empty_git"
    empty_git.mkdir()
    _git(empty_git, "init")
    (empty_git / "a.py").write_text("x = 1\n", encoding="utf-8")
    h_git1 = compute_git_tree_hash(empty_git)
    (empty_git / "a.py").write_text("x = 2\n", encoding="utf-8")
    h_git2 = compute_git_tree_hash(empty_git)
    assert h_git1 != h_git2


def test_compute_git_tree_hash_invalid_paths_raise(tmp_path: Path) -> None:
    """Regression: missing path raises FileNotFoundError; non-directory raises ValueError."""
    from qadar import compute_git_tree_hash

    missing = tmp_path / "does-not-exist"
    with pytest.raises(FileNotFoundError):
        compute_git_tree_hash(missing)

    regular_file = tmp_path / "file.txt"
    regular_file.write_text("not a dir", encoding="utf-8")
    with pytest.raises(ValueError):
        compute_git_tree_hash(regular_file)


# ===========================================================================
# 2. attest_command + ActionGuard integration (happy path & stale 1-byte edit)
# ===========================================================================


def test_attest_command_passing_accepted_by_action_guard(tmp_path: Path) -> None:
    """Regression: a passing command in a real git repo mints an Ed25519
    attestation bound to the exact tree hash, accepted by ActionGuard when
    paired with human approval.
    """
    from qadar import (
        ActionGuard,
        AttestationIssuer,
        AttestCommandResult,
        ProofBundle,
        attest_command,
        compute_git_tree_hash,
    )

    repo = tmp_path / "repo"
    _init_git_repo(repo)

    ci = AttestationIssuer.generate("ci-runner")
    human = AttestationIssuer.generate("human-approver")
    guard = ActionGuard(
        trusted_issuers={
            "ci-runner": ci.public_key_hex,
            "human-approver": human.public_key_hex,
        },
        rules="builtin:proof-carrying-deploy",
    )

    now = 1_765_000_000
    result = attest_command(
        [sys.executable, "-c", "assert 1+1==2"],
        issuer=ci,
        predicate="tests_passed",
        entity_key="payments",
        repo_dir=repo,
        run_id="run-1",
        seq=1,
        ttl_seconds=3600,
        now_epoch=now,
    )

    assert isinstance(result, AttestCommandResult)
    assert result.passed is True
    assert result.returncode == 0
    assert result.mutated_during_run is False
    assert result.tree_hash_before == result.tree_hash_after
    assert result.attestation is not None
    assert result.attestation["payload"]["state_hash"] == result.tree_hash_after
    assert result.attestation["payload"]["exp"] == now + 3600

    current_hash = compute_git_tree_hash(repo)
    assert current_hash == result.tree_hash_after

    bundle = ProofBundle([result.attestation])
    bundle.add(
        human.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash=current_hash,
            run_id="run-1",
            seq=2,
            exp=now + 3600,
            nonce="human-nonce-1",
        )
    )

    verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=current_hash,
        proof=bundle,
        now_epoch=now + 10,
    )
    assert verdict.allowed is True
    assert verdict.violations == []


def test_one_byte_edit_after_attest_command_invalidates_proof_in_action_guard(
    tmp_path: Path,
) -> None:
    """Regression: editing 1 byte in app.py after attest_command changes
    compute_git_tree_hash so ActionGuard.verify rejects the stale tests_passed
    attestation due to state-hash mismatch.
    """
    from qadar import (
        ActionGuard,
        AttestationIssuer,
        ProofBundle,
        attest_command,
        compute_git_tree_hash,
    )

    repo = tmp_path / "repo"
    app = _init_git_repo(repo)

    ci = AttestationIssuer.generate("ci-runner")
    human = AttestationIssuer.generate("human-approver")
    guard = ActionGuard(
        trusted_issuers={
            "ci-runner": ci.public_key_hex,
            "human-approver": human.public_key_hex,
        },
        rules="builtin:proof-carrying-deploy",
    )

    now = 1_765_000_000
    result = attest_command(
        [sys.executable, "-c", "assert 1+1==2"],
        issuer=ci,
        predicate="tests_passed",
        entity_key="payments",
        repo_dir=repo,
        run_id="run-stale",
        seq=1,
        ttl_seconds=3600,
        now_epoch=now,
    )
    assert result.passed is True
    assert result.attestation is not None

    # Edit 1 byte in app.py after tests passed
    app.write_text(app.read_text(encoding="utf-8").replace("+", "-"), encoding="utf-8")
    new_tree_hash = compute_git_tree_hash(repo)
    assert new_tree_hash != result.tree_hash_after

    bundle = ProofBundle([result.attestation])
    bundle.add(
        human.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash=new_tree_hash,
            run_id="run-stale",
            seq=2,
            exp=now + 3600,
            nonce="human-nonce-stale",
        )
    )

    verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=new_tree_hash,
        proof=bundle,
        now_epoch=now + 10,
    )
    assert verdict.allowed is False
    assert len(verdict.violations) >= 1
    assert verdict.violations[0].rule_id == "proof_carrying_deploy"


# ===========================================================================
# 3. Fail-closed: Failing command & TOCTOU mid-run mutation
# ===========================================================================


def test_attest_command_failing_command_mints_no_attestation(tmp_path: Path) -> None:
    """Regression: a command returning non-zero exit code MUST fail closed
    (passed=False, attestation=None).
    """
    from qadar import AttestationIssuer, attest_command

    repo = tmp_path / "repo"
    _init_git_repo(repo)
    ci = AttestationIssuer.generate("ci-runner")

    result = attest_command(
        [sys.executable, "-c", "import sys; sys.exit(1)"],
        issuer=ci,
        predicate="tests_passed",
        entity_key="payments",
        repo_dir=repo,
        run_id="run-fail",
    )

    assert result.passed is False
    assert result.returncode == 1
    assert result.mutated_during_run is False
    assert result.attestation is None


def test_attest_command_toctou_mid_run_mutation_mints_no_attestation(tmp_path: Path) -> None:
    """Regression: a command that exits 0 while mutating the working tree
    mid-execution MUST trigger mutated_during_run=True and mint NO attestation.
    """
    from qadar import AttestationIssuer, attest_command

    repo = tmp_path / "repo"
    _init_git_repo(repo)
    ci = AttestationIssuer.generate("ci-runner")

    result = attest_command(
        [sys.executable, "-c", "open('dirty.txt', 'w').write('x')"],
        issuer=ci,
        predicate="tests_passed",
        entity_key="payments",
        repo_dir=repo,
        run_id="run-toctou",
    )

    assert result.returncode == 0
    assert result.mutated_during_run is True
    assert result.tree_hash_before != result.tree_hash_after
    assert result.passed is False
    assert result.attestation is None


# ===========================================================================
# 4. Key persistence helpers
# ===========================================================================


def test_save_keypair_and_load_issuer_roundtrip_with_0600_perms(tmp_path: Path) -> None:
    """Regression: save_keypair writes <issuer>.key with 0600 permissions and
    <issuer>.pub; load_issuer_from_key_file reconstructs a working issuer.
    """
    import qadar_core

    from qadar.attester import load_issuer_from_key_file, save_keypair

    sk_hex, pk_hex = qadar_core.keygen()
    key_dir = tmp_path / "keys"
    key_path, pub_path = save_keypair("ci-runner", sk_hex, pk_hex, key_dir)

    assert key_path == key_dir / "ci-runner.key"
    assert pub_path == key_dir / "ci-runner.pub"
    assert key_path.exists()
    assert pub_path.exists()
    assert pub_path.read_text(encoding="utf-8").strip() == pk_hex

    if os.name != "nt":
        mode = stat.S_IMODE(key_path.stat().st_mode)
        assert mode == 0o600

    loaded = load_issuer_from_key_file("ci-runner", key_path)
    assert loaded.issuer_id == "ci-runner"
    assert loaded.public_key_hex == pk_hex

    att = loaded.attest(
        predicate="tests_passed",
        entity_key="payments",
        state_hash="sha256:" + "a" * 64,
        run_id="r1",
        seq=1,
        exp=2_000_000_000,
        nonce="n1",
    )
    verify = json.loads(qadar_core.verify_attestation_json(json.dumps(att), pk_hex, 1_765_000_000))
    assert verify["valid"] is True


# ===========================================================================
# 5. CLI E2E: keygen + attest-cmd (exit codes 0, 1, 2)
# ===========================================================================


def test_cli_keygen_and_attest_cmd_e2e(tmp_path: Path) -> None:
    """Regression: end-to-end CLI flow for `python -m qadar.cli keygen` and
    `python -m qadar.cli attest-cmd` including bundle writing, ActionGuard
    acceptance, exit 1 on failed/mutating command (without writing --out),
    and exit 2 on missing key.
    """
    from qadar import ActionGuard, AttestationIssuer, ProofBundle, compute_git_tree_hash

    repo = tmp_path / "repo"
    _init_git_repo(repo)
    key_dir = tmp_path / "keys"
    bundle_file = tmp_path / "proof.json"

    # 1. keygen
    keygen_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "qadar.cli",
            "keygen",
            "--issuer",
            "ci-runner",
            "--out-dir",
            str(key_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert keygen_proc.returncode == 0, keygen_proc.stderr
    keygen_summary = json.loads(keygen_proc.stdout)
    assert keygen_summary["issuer"] == "ci-runner"
    key_file = Path(keygen_summary["key_path"])
    pub_file = Path(keygen_summary["public_key_path"])
    assert key_file.exists()
    assert pub_file.exists()
    if os.name != "nt":
        assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    ci_pub_hex = keygen_summary["public_key_hex"]
    assert pub_file.read_text(encoding="utf-8").strip() == ci_pub_hex

    # 2. attest-cmd passing -> exit 0 & writes ProofBundle JSON at --out
    pass_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "qadar.cli",
            "attest-cmd",
            "--key",
            str(key_file),
            "--issuer",
            "ci-runner",
            "--predicate",
            "tests_passed",
            "--entity",
            "payments",
            "--repo",
            str(repo),
            "--run-id",
            "cli-run-1",
            "--seq",
            "1",
            "--ttl",
            "3600",
            "--out",
            str(bundle_file),
            "--",
            sys.executable,
            "-c",
            "assert 1+1==2",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert pass_proc.returncode == 0, pass_proc.stderr
    assert bundle_file.exists()
    loaded_bundle = ProofBundle.from_json(bundle_file.read_text(encoding="utf-8"))
    assert len(loaded_bundle) == 1

    # Verify the CLI-minted attestation is accepted by ActionGuard
    human = AttestationIssuer.generate("human-approver")
    tree_hash = compute_git_tree_hash(repo)
    loaded_bundle.add(
        human.attest(
            predicate="human_approved",
            entity_key="payments",
            state_hash=tree_hash,
            run_id="cli-run-1",
            seq=2,
            exp=loaded_bundle.attestations[0]["payload"]["exp"],
            nonce="cli-human-nonce",
        )
    )
    guard = ActionGuard(
        trusted_issuers={
            "ci-runner": ci_pub_hex,
            "human-approver": human.public_key_hex,
        },
        rules="builtin:proof-carrying-deploy",
    )
    verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=tree_hash,
        proof=loaded_bundle,
    )
    assert verdict.allowed is True
    assert verdict.violations == []

    # 3. attest-cmd failing command -> exit 1 & writes nothing to --out
    fail_out = tmp_path / "should_not_exist.json"
    fail_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "qadar.cli",
            "attest-cmd",
            "--key",
            str(key_file),
            "--issuer",
            "ci-runner",
            "--predicate",
            "tests_passed",
            "--entity",
            "payments",
            "--repo",
            str(repo),
            "--out",
            str(fail_out),
            "--",
            sys.executable,
            "-c",
            "import sys; sys.exit(1)",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_proc.returncode == 1
    assert not fail_out.exists()

    # 4. attest-cmd mid-run TOCTOU mutation -> exit 1 & writes nothing to --out
    mut_out = tmp_path / "should_not_exist_mut.json"
    mut_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "qadar.cli",
            "attest-cmd",
            "--key",
            str(key_file),
            "--issuer",
            "ci-runner",
            "--predicate",
            "tests_passed",
            "--entity",
            "payments",
            "--repo",
            str(repo),
            "--out",
            str(mut_out),
            "--",
            sys.executable,
            "-c",
            "open('dirty_cli.txt', 'w').write('mutated')",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert mut_proc.returncode == 1
    assert not mut_out.exists()

    # 5. attest-cmd missing key -> exit 2
    bad_key_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "qadar.cli",
            "attest-cmd",
            "--key",
            str(tmp_path / "missing.key"),
            "--issuer",
            "ci-runner",
            "--predicate",
            "tests_passed",
            "--entity",
            "payments",
            "--repo",
            str(repo),
            "--",
            sys.executable,
            "-c",
            "assert 1+1==2",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_key_proc.returncode == 2

    # 6. attest-cmd missing command after -- -> exit 2
    no_cmd_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "qadar.cli",
            "attest-cmd",
            "--key",
            str(key_file),
            "--issuer",
            "ci-runner",
            "--predicate",
            "tests_passed",
            "--entity",
            "payments",
            "--repo",
            str(repo),
            "--",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert no_cmd_proc.returncode == 2


def test_cli_attest_cmd_appends_into_existing_proof_bundle(tmp_path: Path) -> None:
    """Regression: calling attest-cmd multiple times with the same --out path
    appends each signed attestation into a single ProofBundle JSON file.
    """
    from qadar import ActionGuard, ProofBundle, compute_git_tree_hash

    repo = tmp_path / "repo"
    _init_git_repo(repo)
    key_dir = tmp_path / "keys"
    bundle_file = tmp_path / "combined_proof.json"

    ci_keygen = json.loads(
        subprocess.run(
            [
                sys.executable,
                "-m",
                "qadar.cli",
                "keygen",
                "--issuer",
                "ci-runner",
                "--out-dir",
                str(key_dir),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )
    human_keygen = json.loads(
        subprocess.run(
            [
                sys.executable,
                "-m",
                "qadar.cli",
                "keygen",
                "--issuer",
                "human-approver",
                "--out-dir",
                str(key_dir),
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )

    for issuer_id, key_path, predicate, seq in [
        ("ci-runner", ci_keygen["key_path"], "tests_passed", "1"),
        ("human-approver", human_keygen["key_path"], "human_approved", "2"),
    ]:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "qadar.cli",
                "attest-cmd",
                "--key",
                key_path,
                "--issuer",
                issuer_id,
                "--predicate",
                predicate,
                "--entity",
                "payments",
                "--repo",
                str(repo),
                "--run-id",
                "append-run",
                "--seq",
                seq,
                "--out",
                str(bundle_file),
                "--",
                sys.executable,
                "-c",
                "assert True",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

    bundle = ProofBundle.from_json(bundle_file.read_text(encoding="utf-8"))
    assert len(bundle) == 2

    guard = ActionGuard(
        trusted_issuers={
            "ci-runner": ci_keygen["public_key_hex"],
            "human-approver": human_keygen["public_key_hex"],
        },
        rules="builtin:proof-carrying-deploy",
    )
    verdict = guard.verify(
        tool="deploy.prod",
        entity_key="payments",
        state_hash=compute_git_tree_hash(repo),
        proof=bundle,
    )
    assert verdict.allowed is True
    assert verdict.violations == []


def test_save_keypair_rejects_path_traversal_issuer_id(tmp_path: Path) -> None:
    """Regression: save_keypair fails closed on path traversal issuer IDs."""
    import qadar_core

    from qadar.attester import save_keypair

    sk_hex, pk_hex = qadar_core.keygen()
    with pytest.raises(ValueError):
        save_keypair("../escape", sk_hex, pk_hex, tmp_path / "keys")

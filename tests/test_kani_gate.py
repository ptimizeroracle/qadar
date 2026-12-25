"""Unit and CLI tests for scripts/kani_gate.py (cover + KaPilot vacuity gate)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
KANI_GATE_SCRIPT = REPO_ROOT / "scripts" / "kani_gate.py"

HARNESSES: tuple[tuple[str, int], ...] = (
    ("proof_streaming_matches_reference", 1),
    ("proof_entity_non_interference", 1),
    ("proof_capacity_overflow_is_fail_closed", 1),
    ("proof_verify_gate_fail_closed_and_cwe915_clamping", 3),
    ("proof_inductive_temporal_transition_laws_unbounded", 4),
)

OK_FAILED_LINE = " ** 0 of 249 failed (11 unreachable)"


def _ok_result_body(harness_name: str) -> str:
    return (
        f"Check 1: proofs::{harness_name}.assertion.1\n"
        "\t - Status: SUCCESS\n"
        '\t - Description: "internal error: entered unreachable code"\n'
        f"Check 2: proofs::{harness_name}.cover.1\n"
        "\t - Status: SATISFIED\n"
        '\t - Description: "covered condition"\n'
        "Check 11: temporal::StreamingMonitor::<2, 4>::step.assertion.10\n"
        "\t - Status: UNREACHABLE\n"
        '\t - Description: "index out of bounds"\n'
    )


def _vacuity_failed_result_body(harness_name: str) -> str:
    return (
        f"Check 1: proofs::{harness_name}.assertion.99\n"
        "\t - Status: FAILURE\n"
        '\t - Description: "assertion failed: false"\n'
        f"Check 2: proofs::{harness_name}.cover.1\n"
        "\t - Status: SATISFIED\n"
        '\t - Description: "covered condition"\n'
    )


def _build_log(
    items: tuple[tuple[str, int | None, int | None, str, str, str, str], ...],
    *,
    include_results_header: bool = True,
    include_summary_header: bool = True,
) -> str:
    blocks: list[str] = []
    for name, sat, tot, result_body, failed_line, cover_suffix, verdict in items:
        results_header = "RESULTS:\n" if include_results_header else ""
        summary_header = "SUMMARY:\n" if include_summary_header else ""
        cover_line = (
            f" ** {sat} of {tot} cover properties satisfied{cover_suffix}\n"
            if sat is not None and tot is not None
            else ""
        )
        blocks.append(
            f"Checking harness proofs::{name}...\n"
            "CBMC 6.11.0 (cbmc-6.11.0)\n"
            "SAT checker: instance is SATISFIABLE\n"
            "SAT checker: instance is UNSATISFIABLE\n"
            "Runtime Solver: 0.05s\n\n"
            f"{results_header}"
            f"{result_body}\n"
            f"{summary_header}"
            f"{failed_line}\n"
            f"{cover_line}\n"
            f"VERIFICATION:- {verdict}\n"
        )
    return "\n".join(blocks)


def _run_gate(
    tmp_path: Path,
    command: str,
    log_name: str,
    content: str,
    extra_args: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    log_path = tmp_path / log_name
    log_path.write_text(content, encoding="utf-8")
    cmd = [sys.executable, str(KANI_GATE_SCRIPT), command, str(log_path), *(extra_args or [])]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def test_verify_accepts_realistic_passing_kani_log(tmp_path: Path) -> None:
    good_items = tuple(
        (name, count, count, _ok_result_body(name), OK_FAILED_LINE, "", "SUCCESSFUL")
        for name, count in HARNESSES
    )
    res = _run_gate(tmp_path, "verify", "good.log", _build_log(good_items))
    assert res.returncode == 0, res.stderr
    assert "Kani gate OK" in res.stdout
    assert "10/10 cover properties satisfied" in res.stdout


@pytest.mark.parametrize(
    ("case_name", "sat_override", "tot_override", "failed_line", "cover_suffix", "verdict"),
    [
        ("partial_cover_1_of_2", 1, 2, OK_FAILED_LINE, "", "SUCCESSFUL"),
        ("vacuous_cover_0_of_1", 0, 1, OK_FAILED_LINE, "", "SUCCESSFUL"),
        ("zero_covers_0_of_0", 0, 0, OK_FAILED_LINE, "", "SUCCESSFUL"),
        ("missing_cover_line", None, None, OK_FAILED_LINE, "", "SUCCESSFUL"),
        ("cover_unreachable_suffix", 0, 1, OK_FAILED_LINE, " (1 unreachable)", "SUCCESSFUL"),
        ("nonzero_failed_summary", 1, 1, " ** 1 of 249 failed", "", "SUCCESSFUL"),
        ("verification_failed_verdict", 1, 1, OK_FAILED_LINE, "", "FAILED"),
    ],
)
def test_verify_rejects_bad_summary_and_cover_logs(
    tmp_path: Path,
    case_name: str,
    sat_override: int | None,
    tot_override: int | None,
    failed_line: str,
    cover_suffix: str,
    verdict: str,
) -> None:
    items = tuple(
        (
            name,
            sat_override if idx == 0 else count,
            tot_override if idx == 0 else count,
            _ok_result_body(name),
            failed_line if idx == 0 else OK_FAILED_LINE,
            cover_suffix if idx == 0 else "",
            verdict if idx == 0 else "SUCCESSFUL",
        )
        for idx, (name, count) in enumerate(HARNESSES)
    )
    res = _run_gate(tmp_path, "verify", f"{case_name}.log", _build_log(items))
    assert res.returncode != 0, f"Expected non-zero exit for {case_name}"
    assert "FAIL:" in res.stderr


@pytest.mark.parametrize(
    ("case_name", "bad_body"),
    [
        (
            "harness_unreachable_assert",
            f"Check 1: proofs::{HARNESSES[0][0]}.assertion.1\n\t - Status: UNREACHABLE\n",
        ),
        (
            "cover_unreachable",
            f"Check 2: proofs::{HARNESSES[0][0]}.cover.1\n\t - Status: UNREACHABLE\n",
        ),
        (
            "cover_unsatisfiable",
            f"Check 2: proofs::{HARNESSES[0][0]}.cover.1\n\t - Status: UNSATISFIABLE\n",
        ),
        (
            "status_undetermined",
            "Check 3: temporal::StreamingMonitor::<2, 4>::step.assertion.2\n\t - Status: UNDETERMINED\n",
        ),
        (
            "status_failure",
            f"Check 1: proofs::{HARNESSES[0][0]}.assertion.1\n\t - Status: FAILURE\n",
        ),
    ],
)
def test_verify_rejects_forbidden_check_statuses(
    tmp_path: Path,
    case_name: str,
    bad_body: str,
) -> None:
    items = tuple(
        (
            name,
            count,
            count,
            bad_body if idx == 0 else _ok_result_body(name),
            OK_FAILED_LINE,
            "",
            "SUCCESSFUL",
        )
        for idx, (name, count) in enumerate(HARNESSES)
    )
    res = _run_gate(tmp_path, "verify", f"{case_name}.log", _build_log(items))
    assert res.returncode != 0, f"Expected failure on {case_name}"
    assert "FAIL:" in res.stderr


def test_verify_rejects_missing_harness_and_missing_sections(tmp_path: Path) -> None:
    good_items = tuple(
        (name, count, count, _ok_result_body(name), OK_FAILED_LINE, "", "SUCCESSFUL")
        for name, count in HARNESSES
    )
    res_short = _run_gate(tmp_path, "verify", "missing_h.log", _build_log(good_items[:-1]))
    assert res_short.returncode != 0

    no_results_log = _build_log(good_items, include_results_header=False)
    assert _run_gate(tmp_path, "verify", "no_results.log", no_results_log).returncode != 0

    no_summary_log = _build_log(good_items, include_summary_header=False)
    assert _run_gate(tmp_path, "verify", "no_summary.log", no_summary_log).returncode != 0

    missing_file = subprocess.run(
        [sys.executable, str(KANI_GATE_SCRIPT), "verify", str(tmp_path / "nope.log")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_file.returncode != 0


def test_verify_vacuity_passes_when_all_harnesses_fail_and_rejects_vacuous_pass(
    tmp_path: Path,
) -> None:
    all_failed_items = tuple(
        (
            name,
            count,
            count,
            _vacuity_failed_result_body(name),
            " ** 1 of 250 failed",
            "",
            "FAILED",
        )
        for name, count in HARNESSES
    )
    res_ok = _run_gate(
        tmp_path,
        "verify-vacuity",
        "vac_ok.log",
        _build_log(all_failed_items),
        extra_args=["--kani-exit-code", "1"],
    )
    assert res_ok.returncode == 0, res_ok.stderr
    assert "Kani vacuity gate OK" in res_ok.stdout

    # Exit code 0 from cargo kani under --cfg vacuity_probe MUST fail!
    res_rc0 = _run_gate(
        tmp_path,
        "verify-vacuity",
        "vac_rc0.log",
        _build_log(all_failed_items),
        extra_args=["--kani-exit-code", "0"],
    )
    assert res_rc0.returncode != 0
    assert "exited 0" in res_rc0.stderr

    # One harness accidentally printing VERIFICATION:- SUCCESSFUL -> VACUOUS -> MUST fail!
    one_vacuous_items = tuple(
        (
            name,
            count,
            count,
            _ok_result_body(name) if idx == 2 else _vacuity_failed_result_body(name),
            OK_FAILED_LINE if idx == 2 else " ** 1 of 250 failed",
            "",
            "SUCCESSFUL" if idx == 2 else "FAILED",
        )
        for idx, (name, count) in enumerate(HARNESSES)
    )
    res_vacuous = _run_gate(
        tmp_path,
        "verify-vacuity",
        "vac_one_pass.log",
        _build_log(one_vacuous_items),
        extra_args=["--kani-exit-code", "1"],
    )
    assert res_vacuous.returncode != 0
    assert "vacuous harness detected" in res_vacuous.stderr

    # Broken build / empty log exiting non-zero MUST NOT pass vacuity gate!
    res_compile_err = _run_gate(
        tmp_path,
        "verify-vacuity",
        "vac_compile_err.log",
        "error[E0425]: cannot find value `broken` in this scope\n",
        extra_args=["--kani-exit-code", "101"],
    )
    assert res_compile_err.returncode != 0

    # VERIFICATION:- FAILED with 0 failed checks MUST fail!
    zero_failed_items = tuple(
        (
            name,
            count,
            count,
            _vacuity_failed_result_body(name),
            " ** 0 of 250 failed" if idx == 0 else " ** 1 of 250 failed",
            "",
            "FAILED",
        )
        for idx, (name, count) in enumerate(HARNESSES)
    )
    res_zero_failed = _run_gate(
        tmp_path,
        "verify-vacuity",
        "vac_zero_failed.log",
        _build_log(zero_failed_items),
        extra_args=["--kani-exit-code", "1"],
    )
    assert res_zero_failed.returncode != 0

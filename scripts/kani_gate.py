#!/usr/bin/env python3
"""Stdlib-only Kani cover-property and KaPilot vacuity CI gate.

Kani 0.68/0.69 does not fail automatically on uncovered cover properties and
still exits with ``VERIFICATION:- SUCCESSFUL`` even when ``kani::cover!``
properties are unsatisfied or unreachable. This gate enforces both:

1. ``verify <log_path>``: every expected harness must print
   ``VERIFICATION:- SUCCESSFUL``, ``0 of T failed`` (``T >= 1``),
   ``N of M cover properties satisfied`` with ``N == M >= 1`` and no
   unreachable cover suffix, and zero ``UNSATISFIABLE``, ``UNDETERMINED``,
   ``FAILURE``, or harness/cover ``UNREACHABLE`` checks.
2. ``verify-vacuity <log_path> [--kani-exit-code N]``: under
   ``RUSTFLAGS="--cfg vacuity_probe"`` (which injects ``assert!(false)`` into
   every harness), the Kani invocation must exit non-zero and EVERY expected
   harness must appear in the log and report ``VERIFICATION:- FAILED`` with
   at least one failed check (proving preconditions are non-vacuous and not
   hiding a compile failure).
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
from collections.abc import Iterable

DEFAULT_EXPECTED_HARNESSES: tuple[str, ...] = (
    "proof_streaming_matches_reference",
    "proof_entity_non_interference",
    "proof_capacity_overflow_is_fail_closed",
    "proof_verify_gate_fail_closed_and_cwe915_clamping",
    "proof_inductive_temporal_transition_laws_unbounded",
)

_HARNESS_SPLIT_RE = re.compile(r"(?=^Checking harness )", re.MULTILINE)
_HEADER_RE = re.compile(r"^Checking harness\s+(\S+?)(?:\.\.\.)?\s*$")
_RESULTS_RE = re.compile(r"^RESULTS:\s*$", re.MULTILINE)
_SUMMARY_RE = re.compile(r"^SUMMARY:\s*$", re.MULTILINE)
_CHECK_SPLIT_RE = re.compile(r"(?=^Check \d+:\s+)", re.MULTILINE)
_CHECK_HEADER_RE = re.compile(r"^Check \d+:\s+(.+?)\s*$")
_STATUS_RE = re.compile(r"^\s*-\s*Status:\s*(\S+)\b", re.MULTILINE)
_FAILED_RE = re.compile(r"\*\*\s+(\d+)\s+of\s+(\d+)\s+failed")
_COVER_RE = re.compile(r"\*\*\s+(\d+)\s+of\s+(\d+)\s+cover properties satisfied([^\n]*)")
_ALWAYS_FORBIDDEN_STATUSES = frozenset({"UNSATISFIABLE", "UNDETERMINED", "FAILURE"})


def _split_harness_blocks(log_text: str) -> list[str]:
    return [
        block
        for block in _HARNESS_SPLIT_RE.split(log_text)
        if block.startswith("Checking harness ")
    ]


def _extract_sections(block: str) -> tuple[str, str, str, str, str]:
    header = block.splitlines()[0]
    header_match = _HEADER_RE.match(header)
    if not header_match:
        raise ValueError(f"malformed Kani harness header: {header!r}")
    harness_path = header_match.group(1)
    short_name = harness_path.rsplit("::", 1)[-1]

    results_match = _RESULTS_RE.search(block)
    if not results_match:
        raise ValueError(f"missing RESULTS: section in {header}")
    after_results = block[results_match.end() :]
    summary_match = _SUMMARY_RE.search(after_results)
    if not summary_match:
        raise ValueError(f"missing SUMMARY: section in {header}")
    results_section = after_results[: summary_match.start()]
    summary_section = after_results[summary_match.end() :]
    return header, harness_path, short_name, results_section, summary_section


def verify_kani_log(
    log_text: str,
    *,
    expected_harnesses: Iterable[str] = DEFAULT_EXPECTED_HARNESSES,
) -> tuple[bool, str]:
    """Validate a normal Kani verification stdout log."""
    expected = set(expected_harnesses)
    if not expected:
        return False, "FAIL: expected_harnesses must be non-empty"

    blocks = _split_harness_blocks(log_text)
    if len(blocks) < len(expected):
        return False, f"FAIL: expected >= {len(expected)} Kani harnesses, saw {len(blocks)}"

    seen_harnesses: set[str] = set()
    total_covers = 0

    for block in blocks:
        try:
            sections = _extract_sections(block)
        except ValueError as exc:
            return False, f"FAIL: {exc}"
        header, harness_path, short_name, results_section, summary_section = sections

        if short_name in expected:
            seen_harnesses.add(short_name)

        check_blocks = [c for c in _CHECK_SPLIT_RE.split(results_section) if c.startswith("Check ")]
        if not check_blocks:
            return False, f"FAIL: no Check entries found in RESULTS: for {harness_path}"

        for check_block in check_blocks:
            check_header_match = _CHECK_HEADER_RE.match(check_block.splitlines()[0])
            if not check_header_match:
                return False, f"FAIL: malformed Check line in {harness_path}: {check_block!r}"
            check_id = check_header_match.group(1)
            status_match = _STATUS_RE.search(check_block)
            if not status_match:
                return False, f"FAIL: missing Status line for {check_id} in {harness_path}"
            status = status_match.group(1)
            if status in _ALWAYS_FORBIDDEN_STATUSES:
                return False, f"FAIL: forbidden Kani status {status!r} on {check_id}"
            if status == "UNREACHABLE" and (
                check_id.startswith(f"{harness_path}.") or ".cover." in check_id
            ):
                return False, f"FAIL: unreachable harness/cover check {check_id}"

        failed_match = _FAILED_RE.search(summary_section)
        if not failed_match:
            return False, f"FAIL: missing failed-check summary in {header}"
        failed_count, total_checks = int(failed_match.group(1)), int(failed_match.group(2))
        if failed_count != 0 or total_checks < 1:
            msg = (
                f"FAIL: summary check gate failed ({failed_count} of {total_checks} failed) "
                f"in {header}"
            )
            return False, msg

        if (
            "VERIFICATION:- SUCCESSFUL" not in summary_section
            or "VERIFICATION:- FAILED" in summary_section
        ):
            return False, f"FAIL: harness did not succeed: {header}"

        cover_match = _COVER_RE.search(summary_section)
        if not cover_match:
            return False, f"FAIL: missing cover summary in {header}"
        satisfied, total = int(cover_match.group(1)), int(cover_match.group(2))
        cover_suffix = cover_match.group(3)
        if total < 1 or satisfied != total or "unreachable" in cover_suffix.lower():
            msg = f"FAIL: cover gate failed ({satisfied}/{total}{cover_suffix}) in {header}"
            return False, msg
        total_covers += total

    missing = sorted(expected - seen_harnesses)
    if missing:
        return False, f"FAIL: missing expected Kani harnesses: {missing}"

    ok_msg = (
        f"Kani gate OK: {len(blocks)} harnesses verified, "
        f"{total_covers}/{total_covers} cover properties satisfied"
    )
    return True, ok_msg


def verify_vacuity_log(
    log_text: str,
    *,
    kani_exit_code: int | None = None,
    expected_harnesses: Iterable[str] = DEFAULT_EXPECTED_HARNESSES,
) -> tuple[bool, str]:
    """Validate a KaPilot vacuity-probe run (``RUSTFLAGS='--cfg vacuity_probe'``).

    Every expected harness MUST execute and report ``VERIFICATION:- FAILED``
    with at least 1 failed check. Any harness reporting ``VERIFICATION:- SUCCESSFUL``
    proves its preconditions made ``assert!(false)`` unreachable (vacuous proof).
    """
    expected = set(expected_harnesses)
    if not expected:
        return False, "FAIL: expected_harnesses must be non-empty"

    if kani_exit_code is not None and kani_exit_code == 0:
        msg = (
            "FAIL: KaPilot vacuity probe exited 0 "
            "(expected non-zero failure under --cfg vacuity_probe)"
        )
        return False, msg

    blocks = _split_harness_blocks(log_text)
    if len(blocks) < len(expected):
        msg = f"FAIL: vacuity probe expected >= {len(expected)} Kani harnesses, saw {len(blocks)}"
        return False, msg

    seen_harnesses: set[str] = set()
    total_failed_checks = 0

    for block in blocks:
        try:
            sections = _extract_sections(block)
        except ValueError as exc:
            return False, f"FAIL: vacuity probe log malformed ({exc})"
        header, _harness_path, short_name, _results_section, summary_section = sections

        if short_name in expected:
            seen_harnesses.add(short_name)

        if "VERIFICATION:- SUCCESSFUL" in summary_section:
            msg = (
                f"FAIL: vacuous harness detected — {header} reported VERIFICATION:- SUCCESSFUL "
                "under --cfg vacuity_probe"
            )
            return False, msg
        if "VERIFICATION:- FAILED" not in summary_section:
            return False, f"FAIL: vacuity probe missing VERIFICATION:- FAILED in {header}"

        failed_match = _FAILED_RE.search(summary_section)
        if not failed_match:
            return False, f"FAIL: vacuity probe missing failed-check summary in {header}"
        failed_count, total_checks = int(failed_match.group(1)), int(failed_match.group(2))
        if failed_count < 1 or total_checks < 1:
            msg = (
                "FAIL: vacuity probe did not trigger a failing check "
                f"({failed_count} of {total_checks} failed) in {header}"
            )
            return False, msg
        total_failed_checks += failed_count

    missing = sorted(expected - seen_harnesses)
    if missing:
        return False, f"FAIL: vacuity probe missing expected Kani harnesses: {missing}"

    ok_msg = (
        f"Kani vacuity gate OK: {len(blocks)}/{len(blocks)} harnesses failed as expected "
        f"under --cfg vacuity_probe ({total_failed_checks} failed checks)"
    )
    return True, ok_msg


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify Kani cover properties and KaPilot vacuity probe results."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Verify a normal Kani proof run log.")
    p_verify.add_argument("log_path", type=pathlib.Path, help="Path to Kani stdout log file.")
    p_verify.add_argument(
        "--expected-harness",
        action="append",
        dest="expected_harnesses",
        help="Expected harness short name (repeatable; defaults to all 5 Qadar harnesses).",
    )

    p_vac = sub.add_parser(
        "verify-vacuity",
        help="Verify a KaPilot vacuity probe log produced with RUSTFLAGS='--cfg vacuity_probe'.",
    )
    p_vac.add_argument("log_path", type=pathlib.Path, help="Path to vacuity Kani stdout log.")
    p_vac.add_argument(
        "--kani-exit-code",
        type=int,
        default=None,
        help="Exit code returned by cargo kani (must be non-zero if provided).",
    )
    p_vac.add_argument(
        "--expected-harness",
        action="append",
        dest="expected_harnesses",
        help="Expected harness short name (repeatable; defaults to all 5 Qadar harnesses).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    log_path: pathlib.Path = args.log_path
    if not log_path.is_file():
        print(f"FAIL: Kani log file not found: {log_path}", file=sys.stderr)
        return 1

    log_text = log_path.read_text(encoding="utf-8")
    expected: Iterable[str] = args.expected_harnesses or DEFAULT_EXPECTED_HARNESSES

    if args.command == "verify":
        ok, message = verify_kani_log(log_text, expected_harnesses=expected)
    else:
        ok, message = verify_vacuity_log(
            log_text,
            kani_exit_code=args.kani_exit_code,
            expected_harnesses=expected,
        )

    if ok:
        print(message)
        return 0
    print(message, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

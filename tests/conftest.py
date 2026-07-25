"""Project-level conftest — pytest hooks for mutation testing compatibility.

Mutation testers (mutmut) copy the source tree to a temp directory but
may not copy non-Python resource files (e.g. policies/*.rego).  This hook
prevents collection errors from crashing the mutation test suite while
preserving normal pytest behavior.
"""

from __future__ import annotations

from pathlib import Path


def pytest_ignore_collect(collection_path: Path, config) -> bool | None:
    """Skip test files that require policies/default.rego when it's missing.

    Mutmut copies only Python source trees, not non-Python resource files.
    This hook prevents collection errors from crashing the mutation test suite
    while preserving normal pytest behavior.
    Returns True to skip, None to let pytest decide normally.
    """
    _REGOPOLICY_FILES = frozenset(
        {
            "test_differential.py",
            "test_cli.py",
            "test_init.py",
        }
    )
    if collection_path.name in _REGOPOLICY_FILES:
        policy_path = collection_path.parent.parent / "policies" / "default.rego"
        if not policy_path.exists():
            return True
    return None

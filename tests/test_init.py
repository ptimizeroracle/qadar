"""Smoke tests: package imports and version string."""

import toolguard


def test_package_version_is_a_string():
    """Regression: package must expose __version__ for install-time checks."""
    assert isinstance(toolguard.__version__, str)
    assert len(toolguard.__version__) > 0
    # Version must follow semver (major.minor.patch) format
    parts = toolguard.__version__.split(".")
    assert len(parts) == 3, f"Version must be semver, got {toolguard.__version__}"
    assert all(p.isdigit() for p in parts), (
        f"Version parts must be digits, got {toolguard.__version__}"
    )


def test_public_api_exports():
    """Every type the caller needs is importable from the top-level package."""
    assert toolguard.ToolGuard is not None
    assert toolguard.Guard is not None
    assert toolguard.Decision is not None
    assert toolguard.DecisionAction is not None
    assert toolguard.RiskClass is not None
    assert toolguard.RegoPolicy is not None

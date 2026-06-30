"""Smoke tests: package imports and version string."""

import toolguard


def test_package_version_is_a_string():
    """Regression: package must expose __version__ for install-time checks."""
    assert isinstance(toolguard.__version__, str)
    assert toolguard.__version__ == "0.1.0"


def test_public_api_exports():
    """Every type the caller needs is importable from the top-level package."""
    assert toolguard.ToolGuard is not None
    assert toolguard.Decision is not None
    assert toolguard.DecisionAction is not None
    assert toolguard.RiskClass is not None

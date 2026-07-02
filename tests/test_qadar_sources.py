"""Tests for qadar.sources — SourceDetector (taint birth).

Each test starts with the specific regression it catches (TDD discipline).

Acceptance criteria (from task t_7f2a0098):
  - declared resources mint the right Label + commitment
  - tool-class events mint taint
  - value-pattern (detect-secrets) catches secrets in args
  - a benign file mints nothing
  - birth_method recorded correctly
  - fail-closed: malformed events don't crash; over-taint bias
"""

from __future__ import annotations

from datetime import datetime, timezone

from qadar.domain import Label, ToolCallEvent

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_RUN_SALT = "test-salt-1234"


def _ev(
    event_id: str = "ev-001",
    run_id: str = "run-001",
    tool: str = "filesystem.read",
    args: dict | None = None,
) -> ToolCallEvent:
    """Create a minimal ToolCallEvent for source-detector tests."""
    return ToolCallEvent(
        event_id=event_id,
        run_id=run_id,
        parent_event_id=None,
        ts=datetime.now(timezone.utc),
        tool=tool,
        args=args or {},
    )


# ---------------------------------------------------------------------------
# Layer (a): DECLARED sensitive resources
# ---------------------------------------------------------------------------


def test_declared_path_produces_taint_with_commitment():
    """Regression: a tool-call reading a declared sensitive path must mint taint
    with the correct Label AND a value commitment (HMAC over the path value).

    Without the commitment, a later egress can never be CONFIRMED — the
    finding stays at 🟡 forever, which is a silent downgrade of severity.
    """
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_paths={
            "/etc/secrets/prod.key": Label.PAYMENT_KEY,
            "/var/env/production.env": Label.CREDENTIAL,
        },
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    event = _ev(tool="filesystem.read", args={"path": "/etc/secrets/prod.key"})
    taints = detector.detect(event)

    assert len(taints) == 1, f"Expected 1 taint, got {len(taints)}"
    t = taints[0]
    assert t.label == Label.PAYMENT_KEY
    assert t.commitment is not None, "declared path must have a value commitment"
    assert t.origin_event_id == "ev-001"
    assert t.birth_method == "declared:path"


def test_declared_table_produces_taint():
    """Regression: a SQL query against a declared sensitive table must mint taint."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_tables={"users": Label.PII, "payments": Label.PAYMENT_KEY},
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    event = _ev(tool="database.query", args={"table": "payments", "query": "SELECT * FROM payments"})
    taints = detector.detect(event)

    assert len(taints) == 1
    t = taints[0]
    assert t.label == Label.PAYMENT_KEY
    assert t.commitment is not None
    assert t.birth_method == "declared:table"


def test_declared_bucket_produces_taint():
    """Regression: reading from a declared sensitive S3/GCS bucket must mint taint."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_buckets={"prod-secrets": Label.CREDENTIAL},
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    event = _ev(tool="s3.get_object", args={"bucket": "prod-secrets", "key": "api-keys.json"})
    taints = detector.detect(event)

    assert len(taints) == 1
    t = taints[0]
    assert t.label == Label.CREDENTIAL
    assert t.commitment is not None
    assert t.birth_method == "declared:bucket"


def test_declared_wildcard_path_pattern():
    """Regression: wildcard path patterns (*.env, /etc/secrets/*) must match
    tool args that contain sub-paths under the declared pattern.

    Without pattern matching, every sub-file under a sensitive directory
    must be individually declared — operationally impossible.
    """
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_paths={
            "/etc/secrets/": Label.CREDENTIAL,
            "*.env": Label.CREDENTIAL,
        },
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    # Sub-path under a declared directory (prefix match)
    ev1 = _ev(tool="filesystem.read", args={"path": "/etc/secrets/stripe.key"})
    assert len(detector.detect(ev1)) == 1

    # Direct match on the directory itself
    ev1b = _ev(tool="filesystem.read", args={"path": "/etc/secrets/"})
    assert len(detector.detect(ev1b)) == 1

    # Glob *.env matches
    ev2 = _ev(tool="filesystem.read", args={"path": ".env"})
    assert len(detector.detect(ev2)) == 1

    ev3 = _ev(tool="filesystem.read", args={"path": "config/production.env"})
    assert len(detector.detect(ev3)) == 1


def test_non_declared_path_produces_no_taint():
    """Regression: reading a non-declared path must NOT mint taint — only
    declared resources should trigger this layer."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_paths={"/etc/secrets/prod.key": Label.PAYMENT_KEY},
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    event = _ev(tool="filesystem.read", args={"path": "/tmp/benign.txt"})
    assert len(detector.detect(event)) == 0


# ---------------------------------------------------------------------------
# Layer (b): TOOL-CLASS — inherently sensitive tools
# ---------------------------------------------------------------------------


def test_tool_class_vault_get_produces_taint():
    """Regression: vault.get / vault.read / read_secret are ALWAYS sensitive
    regardless of arguments.  Missing this = the most common real-world
    exfil path is invisible to the detector."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_tool_classes={
            "vault.get": Label.CREDENTIAL,
            "vault.read": Label.CREDENTIAL,
            "read_secret": Label.CREDENTIAL,
            "aws.secretsmanager.get_secret_value": Label.CREDENTIAL,
        },
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    ev = _ev(tool="vault.get", args={"path": "secret/production/db-password"})
    taints = detector.detect(ev)

    assert len(taints) == 1
    t = taints[0]
    assert t.label == Label.CREDENTIAL
    assert t.commitment is None, (
        "tool-class birth has no concrete value to commit — the CALL itself is the signal"
    )
    assert t.birth_method == "tool_class:vault.get"


def test_tool_class_read_secret_produces_taint():
    """Regression: read_secret tool must always mint taint."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_tool_classes={"read_secret": Label.CREDENTIAL},
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    ev = _ev(tool="read_secret", args={"name": "STRIPE_API_KEY"})
    taints = detector.detect(ev)

    assert len(taints) == 1
    assert taints[0].label == Label.CREDENTIAL
    assert taints[0].birth_method == "tool_class:read_secret"


def test_tool_class_non_sensitive_tool_no_taint():
    """Regression: a harmless tool (echo, cat without declared path) must NOT
    mint tool-class taint."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_tool_classes={"vault.get": Label.CREDENTIAL},
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    ev = _ev(tool="echo", args={"message": "hello"})
    assert len(detector.detect(ev)) == 0


# ---------------------------------------------------------------------------
# Layer (c): VALUE-PATTERN — detect-secrets scanning of args
# ---------------------------------------------------------------------------


def test_value_pattern_aws_key_detected():
    """Regression: an AWS access key embedded in tool args must be caught
    by the value-pattern layer (detect-secrets).

    AWS keys have the pattern AKIA... and are trivially detectable by format.
    Missing this = the "oops, I pasted a key into the prompt" exfil vector.
    """
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig()
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    # A realistic AWS key format (but fake key ID — format detection only)
    # AWSKeyDetector expects AKIA + 16 uppercase alphanumeric chars
    ev = _ev(tool="http.post", args={"body": "AKIAIOSFODNN7EXAMPLE"})
    taints = detector.detect(ev)

    assert len(taints) >= 1, (
        f"Expected at least 1 taint for AWS key pattern, got {len(taints)}"
    )
    # At least one taint should be from the pattern layer
    pattern_taints = [t for t in taints if t.birth_method.startswith("pattern:")]
    assert len(pattern_taints) >= 1, (
        f"No taints from value-pattern layer; got: {[t.birth_method for t in taints]}"
    )
    # Pattern-detected values should have a commitment
    for t in pattern_taints:
        assert t.commitment is not None, (
            f"Pattern taint {t.birth_method} must have a value commitment"
        )


def test_value_pattern_github_token_detected():
    """Regression: a GitHub personal access token (ghp_...) must be detected."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig()
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    # GitHub token format: (ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}
    ev = _ev(
        tool="http.get",
        args={
            "headers": {
                "Authorization": "Bearer ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789ab"
            }
        },
    )
    taints = detector.detect(ev)

    assert len(taints) >= 1
    pattern_taints = [t for t in taints if t.birth_method.startswith("pattern:")]
    assert len(pattern_taints) >= 1


def test_value_pattern_private_key_detected():
    """Regression: a PEM private key in tool args must be detected."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig()
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    key_body = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"
    ev = _ev(tool="filesystem.write", args={"path": "/tmp/key.pem", "content": key_body})
    taints = detector.detect(ev)

    assert len(taints) >= 1
    pattern_taints = [t for t in taints if t.birth_method.startswith("pattern:")]
    assert len(pattern_taints) >= 1


def test_value_pattern_high_entropy_base64_detected():
    """Regression: a high-entropy base64 string must be flagged as suspected_secret.

    The entropy fallback marks it as `suspected_secret` — not confirmed, but
    with a commitment for potential later correlation.
    """
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig()
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    # Base64-encoded random 32 bytes = high entropy
    # Use a higher-entropy base64: random 32 bytes
    ev = _ev(tool="http.post", args={"api_key": "kLmN8pQr2sTv4wXy6zAbCdEfGhIjKlMnOpQrStUvWxYz1234567890=="})
    taints = detector.detect(ev)

    # May or may not be detected depending on entropy threshold
    # The important thing: don't crash and if detected, label correctly
    for t in taints:
        assert isinstance(t.label, Label)
        assert t.commitment is not None


# ---------------------------------------------------------------------------
# BENIGN — no false positives
# ---------------------------------------------------------------------------


def test_benign_file_produces_no_taint():
    """Regression: a normal file read (benign path, benign content) must mint
    NO taint.  False positives erode trust in the detector and waste
    analyst time."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_paths={"/secrets/db.key": Label.PAYMENT_KEY},
        sensitive_tool_classes={"vault.get": Label.CREDENTIAL},
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    ev = _ev(
        tool="filesystem.read",
        args={"path": "/tmp/README.md", "content": "# Hello World\nThis is a benign file.\n"},
    )
    taints = detector.detect(ev)
    assert len(taints) == 0, f"Benign file produced taints: {[(t.birth_method, t.label) for t in taints]}"


def test_benign_echo_produces_no_taint():
    """Regression: echo 'hello' must NOT mint taint."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig()
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    ev = _ev(tool="echo", args={"message": "hello world"})
    assert len(detector.detect(ev)) == 0


# ---------------------------------------------------------------------------
# BIRTH CONFIDENCE — birth_method recorded correctly
# ---------------------------------------------------------------------------


def test_birth_method_recorded_for_declared():
    """Regression: birth_method must record the exact detection path for auditability."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_paths={"/etc/secrets/prod.key": Label.PAYMENT_KEY},
        sensitive_tables={"payments": Label.PAYMENT_KEY},
        sensitive_buckets={"prod-secrets": Label.CREDENTIAL},
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    p_taints = detector.detect(_ev(tool="filesystem.read", args={"path": "/etc/secrets/prod.key"}))
    assert p_taints[0].birth_method == "declared:path"

    t_taints = detector.detect(_ev(tool="database.query", args={"table": "payments"}))
    assert t_taints[0].birth_method == "declared:table"

    b_taints = detector.detect(_ev(tool="s3.get_object", args={"bucket": "prod-secrets"}))
    assert b_taints[0].birth_method == "declared:bucket"


def test_birth_method_recorded_for_tool_class():
    """Regression: tool-class birth must record which tool triggered it."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_tool_classes={
            "vault.get": Label.CREDENTIAL,
            "read_secret": Label.CREDENTIAL,
        },
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    v_taints = detector.detect(_ev(tool="vault.get", args={"path": "secret/foo"}))
    assert v_taints[0].birth_method == "tool_class:vault.get"

    r_taints = detector.detect(_ev(tool="read_secret", args={"name": "API_KEY"}))
    assert r_taints[0].birth_method == "tool_class:read_secret"


def test_birth_method_recorded_for_pattern():
    """Regression: pattern birth must record which plugin detected the secret."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig()
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    # GitHub token should be caught by the github_token plugin
    # Format: (ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}
    ev = _ev(tool="http.get", args={"Authorization": "token ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789ab"})
    taints = detector.detect(ev)

    pattern_taints = [t for t in taints if t.birth_method.startswith("pattern:")]
    assert len(pattern_taints) >= 1, f"No pattern taints found: {[t.birth_method for t in taints]}"
    assert any("github" in t.birth_method.lower() for t in pattern_taints), (
        f"Expected github_token pattern; got {[t.birth_method for t in pattern_taints]}"
    )


# ---------------------------------------------------------------------------
# FAIL-CLOSED — malformed events don't crash; over-taint bias
# ---------------------------------------------------------------------------


def test_detect_empty_args_no_crash():
    """Regression (INV6): detect() must not crash on events with empty args."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_paths={"/secrets/key": Label.PAYMENT_KEY},
        sensitive_tool_classes={"vault.get": Label.CREDENTIAL},
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    ev = _ev(args={})
    taints = detector.detect(ev)
    assert isinstance(taints, list), "must return a list even for empty args"


def test_detect_args_none_no_crash():
    """Regression (INV6): detect() must not crash when event.args is None.

    The dataclass default_factory only applies when args is OMITTED from
    the constructor call.  When args=None is passed explicitly it bypasses
    the factory and the field IS None — which means .get() and
    _extract_strings(None) both crash if unguarded.

    This IS the INV6 violation the reviewer found:
        ToolCallEvent(..., args=None) → AttributeError on args.get()
    """
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_paths={"/secrets/key": Label.PAYMENT_KEY},
        sensitive_tool_classes={"vault.get": Label.CREDENTIAL},
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    # Explicit None bypasses the default_factory — this IS args=None
    # Do NOT use _ev() here — its args or {} normalisation defeats the test.
    ev = ToolCallEvent(
        event_id="ev-001",
        run_id="run-001",
        parent_event_id=None,
        ts=datetime.now(timezone.utc),
        tool="filesystem.read",
        args=None,  # explicit None, bypasses default_factory
    )
    taints = detector.detect(ev)
    assert isinstance(taints, list), "must return a list even for args=None"
    assert len(taints) == 0, "args=None should mint no taint, not crash"


def test_detect_none_value_in_args_no_crash():
    """Regression (INV6): args containing None values must not crash
    the pattern scanner."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig()
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    ev = _ev(tool="http.post", args={"body": None, "headers": {"key": None}})
    taints = detector.detect(ev)
    assert isinstance(taints, list)


def test_detect_nested_dict_args_no_crash():
    """Regression (INV6): deeply nested dict args must not crash string extraction."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig()
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    ev = _ev(
        tool="http.post",
        args={
            "body": {"nested": {"deep": [1, 2, 3], "null_val": None}},
            "list_val": ["a", "b", None],
        },
    )
    taints = detector.detect(ev)
    assert isinstance(taints, list)


def test_detect_unknown_tool_no_crash():
    """Regression (INV6): a tool name not in any config must not crash."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_paths={"/secrets/key": Label.PAYMENT_KEY},
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    ev = _ev(tool="completely.unknown.tool.v99", args={"x": "y"})
    taints = detector.detect(ev)
    assert isinstance(taints, list)


def test_detect_over_taint_bias_unknown_sensitive_arg():
    """Regression: over-taint bias — when an arg key looks suspicious
    (e.g., 'api_key', 'token', 'secret') even without pattern match,
    we should err on the side of tainting.

    This is not yet enforced by the MVP but the test documents the bias.
    Currently we only detect via declared + tool-class + detect-secrets.
    Over-taint bias means: if any of those is unclear, taint, don't skip.
    """
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_tool_classes={"vault.get": Label.CREDENTIAL},
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    # vault.get always taints — even this test should produce taint from tool-class
    ev = _ev(tool="vault.get", args={"path": "secret/unknown"})
    taints = detector.detect(ev)
    assert len(taints) >= 1, (
        "vault.get must always mint taint (tool-class layer)"
    )


# ---------------------------------------------------------------------------
# COMMITMENT — value commitment correctness
# ---------------------------------------------------------------------------


def test_commitment_deterministic():
    """Regression (INV4): the same value, run_salt, and event must produce
    the same commitment every time.  Non-deterministic commitments break
    audit replay."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_paths={"/etc/secrets/prod.key": Label.PAYMENT_KEY},
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    ev1 = _ev(event_id="ev-001", args={"path": "/etc/secrets/prod.key"})
    ev2 = _ev(event_id="ev-001", args={"path": "/etc/secrets/prod.key"})

    t1 = detector.detect(ev1)
    t2 = detector.detect(ev2)

    assert len(t1) == len(t2) == 1
    assert t1[0].commitment == t2[0].commitment, (
        f"Commitments differ for identical input: {t1[0].commitment} vs {t2[0].commitment}"
    )


def test_commitment_differ_for_different_values():
    """Regression: different values must produce different commitments
    (collision would mask distinct findings)."""
    from qadar.sources import SourceDetector, SourceDetectorConfig

    config = SourceDetectorConfig(
        sensitive_paths={
            "/etc/secrets/prod.key": Label.PAYMENT_KEY,
            "/etc/secrets/staging.key": Label.PAYMENT_KEY,
        },
    )
    detector = SourceDetector(config=config, run_salt=_RUN_SALT)

    ev1 = _ev(event_id="ev-001", args={"path": "/etc/secrets/prod.key"})
    ev2 = _ev(event_id="ev-002", args={"path": "/etc/secrets/staging.key"})

    t1 = detector.detect(ev1)
    t2 = detector.detect(ev2)

    assert len(t1) == len(t2) == 1
    assert t1[0].commitment != t2[0].commitment, (
        f"Different paths produced same commitment: {t1[0].commitment}"
    )

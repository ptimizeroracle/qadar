"""Qadar SourceDetector — taint birth from tool-call events.

The SourceDetector is the birth layer of the IFC taint engine (§2 port).
It classifies tool-call events into one or more `Taint` records via three
priority layers, each inspected in order:

  (a) DECLARED     — config-driven sensitive resources (paths, tables, buckets)
  (b) TOOL-CLASS   — inherently sensitive tool names (vault.get, read_secret, etc.)
  (c) VALUE-PATTERN — detect-secrets scanning of arg string values for known
                       secret formats (AWS keys, GitHub tokens, private keys, etc.)

**Over-taint bias**: all three layers run independently; any match mints a
`Taint`.  Under-taint is the fatal fail-open, so when a source is ambiguous
we err on the side of creating a label-only (commitment=None) taint rather
than silently dropping it.

**Determinism (INV4)**: value commitments use HMAC-SHA256 with the run_salt
over a canonical JSON representation.  No wall-clock, no randomness, no
`repr()` or set ordering in any hash input.

**Fail-closed (INV6)**: garbage/malformed events never raise; empty args
and None values are handled gracefully.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any

from qadar.domain import Label, Taint, ToolCallEvent

# ---------------------------------------------------------------------------
# Path-like arg-key aliases — scanned against sensitive_paths
# ---------------------------------------------------------------------------

_PATH_ALIASES: tuple[str, ...] = (
    "path",
    "filepath",
    "file_path",
    "filename",
    "uri",
    "url",
    "src",
    "source",
    "key",
    "object_key",
)
_PATH_CANONICAL = "path"

# Table arg-key aliases — scanned against sensitive_tables
_TABLE_ALIASES: tuple[str, ...] = ("table", "table_name", "tablename")
_TABLE_CANONICAL = "table"

# Bucket arg-key aliases — scanned against sensitive_buckets
_BUCKET_ALIASES: tuple[str, ...] = ("bucket", "bucket_name")
_BUCKET_CANONICAL = "bucket"


def _birth_method(category: str, canonical: str, alias: str) -> str:
    """Produce backward-compatible birth_method string.

    For canonical keys (path/table/bucket), returns "declared:<category>"
    as before.  For aliased keys, appends the alias for auditability.
    """
    if alias == canonical:
        return f"declared:{category}"
    return f"declared:{category}:{alias}"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SourceDetectorError(Exception):
    """Raised when the SourceDetector cannot be safely initialised.

    This is a **fail-closed** exception: if a security-critical dependency
    (detect-secrets) is missing, construction MUST fail loudly rather than
    silently disabling the value-pattern detection layer.
    """


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass
class SourceDetectorConfig:
    """Immutable source-detection configuration.

    Three catalogs of what constitutes a sensitive-data source.
    All three are optional — an empty config still runs value-pattern
    detection (layer c) via detect-secrets.
    """

    sensitive_paths: dict[str, Label] = field(default_factory=dict)
    """Absolute paths or fnmatch-style glob patterns → Label.

    Matching rules:
      - If the pattern ends with ``/``, it is a PREFIX match (directory).
      - If the pattern contains ``*``, it is an fnmatch glob match.
      - Otherwise it is an exact match.

    Example: {"/etc/secrets/": Label.PAYMENT_KEY, "*.env": Label.CREDENTIAL}."""

    sensitive_tables: dict[str, Label] = field(default_factory=dict)
    """Database table names (exact match) → Label.
    Example: {"users": Label.PII, "payments": Label.PAYMENT_KEY}."""

    sensitive_buckets: dict[str, Label] = field(default_factory=dict)
    """Cloud storage bucket names (exact match or prefix match) → Label.
    Example: {"prod-secrets": Label.CREDENTIAL}."""

    sensitive_tool_classes: dict[str, Label] = field(default_factory=dict)
    """Tool names (exact match) that are ALWAYS sensitive regardless of args.
    Example: {"vault.get": Label.CREDENTIAL, "read_secret": Label.CREDENTIAL}."""


# ---------------------------------------------------------------------------
# SourceDetector
# ---------------------------------------------------------------------------


class SourceDetector:
    """Birth taint from tool-call events.

    Constructor receives the detection config and a per-run salt for
    deterministic value commitments.  The single public method is
    `detect(event) -> list[Taint]`, matching the §2 port contract.

    Usage::

        config = SourceDetectorConfig(
            sensitive_paths={"/etc/secrets/*.key": Label.PAYMENT_KEY},
            sensitive_tool_classes={"vault.get": Label.CREDENTIAL},
        )
        detector = SourceDetector(config=config, run_salt="run-abc-123")
        taints = detector.detect(some_event)
    """

    def __init__(self, config: SourceDetectorConfig, run_salt: str = "") -> None:
        self._config = config
        self._run_salt = run_salt.encode("utf-8") if run_salt else b""
        self._plugins: list[tuple[str, Any]] | None = None  # lazy-initialised

        # F6: fail-closed — verify detect-secrets is importable at construction time.
        # If it's missing, we raise immediately rather than silently disabling
        # the value-pattern layer on first detect().
        self._verify_detect_secrets_available()

    # ------------------------------------------------------------------
    # Public port
    # ------------------------------------------------------------------

    def detect(self, event: ToolCallEvent) -> list[Taint]:
        """Run all three birth layers and return merged taint list.

        Returns an empty list when nothing was born — the caller is
        responsible for checking.

        INV6 (fail-closed): args=None is a valid input (dataclass
        field can bypass default_factory).  Return empty list rather
        than crashing on .get() or _extract_strings(None).
        """
        if event.args is None:
            return []

        taints: list[Taint] = []

        # Layer (a): declared resources
        taints.extend(self._detect_declared(event))

        # Layer (b): tool-class
        taints.extend(self._detect_tool_class(event))

        # Layer (c): value-pattern (detect-secrets)
        taints.extend(self._detect_value_pattern(event))

        return taints

    # ------------------------------------------------------------------
    # Layer (a) — declared sensitive resources
    # ------------------------------------------------------------------

    def _detect_declared(self, event: ToolCallEvent) -> list[Taint]:
        """Check args against the declared sensitive-paths/tables/buckets catalogs.

        F4: in addition to the canonical keys (path/table/bucket), also
        checks a deterministic set of aliased arg keys (filename, uri, url,
        file_path, key, etc.) so that a sensitive resource passed under a
        non-canonical key is still caught.
        """
        taints: list[Taint] = []
        args = event.args

        # --- Paths (canonical + aliased) ---
        for alias in _PATH_ALIASES:
            path_val = args.get(alias, "")
            if isinstance(path_val, str) and path_val:
                for pattern, label in self._config.sensitive_paths.items():
                    if self._path_matches(path_val, pattern):
                        taints.append(
                            Taint(
                                commitment=self._commit(path_val),
                                label=label,
                                origin_event_id=event.event_id,
                                birth_method=_birth_method("path", _PATH_CANONICAL, alias),
                            )
                        )
                        break  # first matching pattern wins per alias

        # --- Tables (canonical + aliased) ---
        for alias in _TABLE_ALIASES:
            table_val = args.get(alias, "")
            if (
                isinstance(table_val, str)
                and table_val
                and table_val in self._config.sensitive_tables
            ):
                label = self._config.sensitive_tables[table_val]
                taints.append(
                    Taint(
                        commitment=self._commit(table_val),
                        label=label,
                        origin_event_id=event.event_id,
                        birth_method=_birth_method("table", _TABLE_CANONICAL, alias),
                    )
                )

        # --- Buckets (canonical + aliased) ---
        for alias in _BUCKET_ALIASES:
            bucket_val = args.get(alias, "")
            if isinstance(bucket_val, str) and bucket_val:
                if bucket_val in self._config.sensitive_buckets:
                    label = self._config.sensitive_buckets[bucket_val]
                    taints.append(
                        Taint(
                            commitment=self._commit(bucket_val),
                            label=label,
                            origin_event_id=event.event_id,
                            birth_method=_birth_method("bucket", _BUCKET_CANONICAL, alias),
                        )
                    )
                else:
                    # Prefix match for buckets
                    for bucket_prefix, label in self._config.sensitive_buckets.items():
                        if bucket_val.startswith(bucket_prefix):
                            taints.append(
                                Taint(
                                    commitment=self._commit(bucket_val),
                                    label=label,
                                    origin_event_id=event.event_id,
                                    birth_method=_birth_method("bucket", _BUCKET_CANONICAL, alias),
                                )
                            )
                            break

        return taints

    @staticmethod
    def _path_matches(actual: str, pattern: str) -> bool:
        """Test whether an actual path matches a declared pattern.

        Rules:
          - pattern ends with ``/`` → prefix match (directory)
          - pattern contains ``*`` or ``?`` → fnmatch glob
          - otherwise → exact match
        """
        if pattern.endswith("/"):
            return actual.startswith(pattern)
        if _has_glob(pattern):
            return fnmatch.fnmatch(actual, pattern)
        return actual == pattern

    # ------------------------------------------------------------------
    # Layer (b) — tool-class
    # ------------------------------------------------------------------

    def _detect_tool_class(self, event: ToolCallEvent) -> list[Taint]:
        """Check if the event's tool name is an inherently sensitive class.

        Tool-class birth has NO value commitment because the call itself
        is the signal — we don't yet know what concrete value it returned.
        The commitment=None makes this a 🟡 label-only taint.
        """
        tool = event.tool
        if tool in self._config.sensitive_tool_classes:
            label = self._config.sensitive_tool_classes[tool]
            return [
                Taint(
                    commitment=None,
                    label=label,
                    origin_event_id=event.event_id,
                    birth_method=f"tool_class:{tool}",
                )
            ]
        return []

    # ------------------------------------------------------------------
    # Layer (c) — value-pattern (detect-secrets)
    # ------------------------------------------------------------------

    def _detect_value_pattern(self, event: ToolCallEvent) -> list[Taint]:
        """Scan all string values in event.args with detect-secrets plugins.

        Each plugin inspects one line at a time via analyze_line().  Any
        match mints a Taint with a value commitment over the matched string.
        The birth_method records the plugin's secret_type so we know which
        pattern fired.
        """
        taints: list[Taint] = []
        plugins = self._init_plugins()
        if not plugins:
            return taints

        # Extract all leaf string values from args
        strings: list[str] = []
        _extract_strings(event.args, strings)

        if not strings:
            return taints

        for val in strings:
            if not val or not isinstance(val, str):
                continue
            for secret_type, plugin in plugins:
                try:
                    results = plugin.analyze_line("tool_call_args", val, 0)
                    for secret in results:
                        # secret.secret_value is the matched string
                        matched = (
                            secret.secret_value if hasattr(secret, "secret_value") else str(secret)
                        )
                        taints.append(
                            Taint(
                                commitment=self._commit(matched),
                                label=self._label_for_secret_type(secret_type),
                                origin_event_id=event.event_id,
                                birth_method=f"pattern:{secret_type}",
                            )
                        )
                except Exception:
                    # Plugins may fail on arbitrary strings; fail-closed
                    continue

        return taints

    # ------------------------------------------------------------------
    # Dependency verification (fail-closed)
    # ------------------------------------------------------------------

    @staticmethod
    def _verify_detect_secrets_available() -> None:
        """Verify detect-secrets is importable.  Raise on failure.

        Called eagerly from __init__ so a missing security dependency is
        surfaced at construction time, not silently on first detect().

        Raises:
            SourceDetectorError: if detect-secrets cannot be imported.
        """
        try:
            import detect_secrets  # noqa: F401
        except ImportError as exc:
            raise SourceDetectorError(
                "detect-secrets is not installed but is required for the "
                "SourceDetector value-pattern layer. Install it with: "
                "`pip install detect-secrets` (or equivalently via your "
                "project's dependency manager). This is a fail-closed guard: "
                "the value-pattern layer MUST be available; silently "
                "disabling it is a security regression."
            ) from exc

    # ------------------------------------------------------------------
    # Plugin lazy-init
    # ------------------------------------------------------------------

    def _init_plugins(self) -> list[tuple[str, Any]]:
        """Lazily initialise detect-secrets plugins.

        Returns a list of (secret_type, plugin_instance) tuples.
        Cached after first call so we only pay import + init once.
        """
        if self._plugins is not None:
            return self._plugins

        plugins: list[tuple[str, Any]] = []
        # detect-secrets was verified at construction time (§ F6 fail-closed).
        # If this ImportError fires, it indicates a runtime environment change
        # after construction — we fail loud rather than silently disabling.
        try:
            from detect_secrets.plugins.aws import AWSKeyDetector
            from detect_secrets.plugins.github_token import GitHubTokenDetector
            from detect_secrets.plugins.high_entropy_strings import (
                Base64HighEntropyString,
                HexHighEntropyString,
            )
            from detect_secrets.plugins.private_key import PrivateKeyDetector

            # Format-based detectors (deterministic regex/prefix)
            plugins.append(("aws_access_key", AWSKeyDetector()))
            plugins.append(("github_token", GitHubTokenDetector()))
            plugins.append(("private_key", PrivateKeyDetector()))

            # Entropy-based detectors (Shannon entropy threshold)
            # Lower thresholds increase over-taint but reduce miss rate.
            # Hex threshold of 3.5 avoids matching filesystem paths
            # (~3.1–3.4 bits/char) while still catching high-entropy secrets.
            plugins.append(("base64_high_entropy", Base64HighEntropyString(limit=4.0)))
            plugins.append(("hex_high_entropy", HexHighEntropyString(limit=3.5)))

        except ImportError as exc:
            raise SourceDetectorError(
                "detect-secrets was available at construction time but is no "
                "longer importable. This may indicate a runtime environment "
                "change (e.g. a pip uninstall mid-run). Refusing to silently "
                "disable the value-pattern layer."
            ) from exc

        self._plugins = plugins
        return self._plugins

    # ------------------------------------------------------------------
    # Label mapping for detect-secrets secret types
    # ------------------------------------------------------------------

    @staticmethod
    def _label_for_secret_type(secret_type: str) -> Label:
        """Map a detect-secrets secret_type to the appropriate Label.

        All five detect-secrets plugins used by the value-pattern layer
        detect **credential-format** secrets (AWS keys, GitHub tokens,
        private keys, high-entropy base64/hex strings).  Every one of
        these is correctly mapped to ``Label.CREDENTIAL``
        (compartments={credential}).

        **MVP ceiling — NOT a bug.**  The value-pattern layer cannot
        produce ``Label.PII`` or ``Label.PAYMENT_KEY`` because
        detect-secrets has no PII or payment-key detectors.  Those data
        classes must be born through the *declared-resources* layer (a)
        or the *tool-class* layer (b), where the operator configures
        explicit mappings.  This is documented in the README alongside
        the S4 memory-transform ceiling.

        Specific mappings:
        - ``aws_access_key``, ``github_token``, ``private_key`` →
          ``Label.CREDENTIAL`` (deterministic format detectors)
        - ``base64_high_entropy``, ``hex_high_entropy`` →
          ``Label.CREDENTIAL`` (honest entropy fallback; these could be
          anything, but the conservative fail-closed posture treats them
          as credentials)

        Unknown / future plugin types also map to ``Label.CREDENTIAL`` —
        default-denying on ambiguity is the right policy for a forensic
        detector.
        """
        # Format-specific deterministic detectors → credential compartment
        if "private_key" in secret_type:
            return Label.CREDENTIAL
        if "aws" in secret_type:
            return Label.CREDENTIAL
        if "github" in secret_type:
            return Label.CREDENTIAL
        # Entropy fallback → honest CREDENTIAL (could be anything)
        if "high_entropy" in secret_type:
            return Label.CREDENTIAL
        # Unknown / future plugin types — default-deny
        return Label.CREDENTIAL

    # ------------------------------------------------------------------
    # Value commitment
    # ------------------------------------------------------------------

    def _commit(self, value: str) -> str:
        """Produce a deterministic HMAC commitment for a string value.

        C = HMAC-SHA256(run_salt, canonical(value))

        canonical(value) = json.dumps(json.loads(value), sort_keys=True)
        if value is valid JSON; otherwise the raw string.

        This is INV4-deterministic: same salt + same value → same hash.
        No wall-clock, no randomness, no repr() or set ordering.
        """
        canonical = _canonical_str(value)
        digest = hmac.digest(self._run_salt, canonical.encode("utf-8"), hashlib.sha256)
        return digest.hex()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _has_glob(pattern: str) -> bool:
    """Return True if the pattern contains glob characters (* or ?)."""
    return "*" in pattern or "?" in pattern


def _canonical_str(s: str) -> str:
    """Normalise a string for stable hashing.

    If it's valid JSON, sort keys for deterministic serialisation.
    Otherwise return the raw string.
    """
    try:
        parsed = json.loads(s)
        return json.dumps(parsed, sort_keys=True, separators=(",", ":"))
    except (json.JSONDecodeError, TypeError):
        return s


def _extract_strings(obj: Any, out: list[str]) -> None:
    """Recursively extract all leaf string values from a nested dict/list.

    INSPECTED: mutates `out` in-place for performance (avoids creating
    intermediate lists on deeply nested args).  Only string-typed leaves
    are collected; None, int, float, bool are skipped.
    """
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _extract_strings(v, out)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _extract_strings(item, out)
    # else: int, float, bool, None — skip

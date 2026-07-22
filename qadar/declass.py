"""Qadar DeclassPolicy — OPA-backed declassification authorization.

The DeclassPolicy is the authorization layer of the IFC taint engine (§2 port).
It answers: "Is this label authorized to flow to this sink?"

Uses the REAL opa binary via subprocess — never a hollow fallback.
If OPA is absent, construction MUST raise RuntimeError (the "Rego differential
gate" pattern — identical to how ToolGuard's RegoPolicy fails-fast in 'auto'
mode when no real engine is available).

Short-circuit: internal sinks (is_egress=False) always return True without
hitting OPA — no data crosses the trust boundary, so declassification is moot.

Design (Ousterhout deep module):
    One public method is_authorized(label, sink) -> bool.
    OPA subprocess management, JSON serialization, result parsing,
    fail-closed default-deny, and the short-circuit are all hidden inside.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from qadar.domain import Label, SinkInfo

# ---------------------------------------------------------------------------
# Default policy path (relative to repo root)
# ---------------------------------------------------------------------------

_DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "declass.rego"


# ---------------------------------------------------------------------------
# DeclassPolicy
# ---------------------------------------------------------------------------


class DeclassPolicy:
    """OPA-backed declassification authorization.

    Parameters
    ----------
    policy_path : str or Path, optional
        Path to the declass.rego policy file.  Defaults to the bundled
        ``policies/declass.rego`` relative to the repo root.

    engine : str, optional
        Rego engine to use.  Only ``"opa"`` is supported.
        Default is ``"opa"``.

    Raises
    ------
    RuntimeError
        If ``engine="opa"`` and the ``opa`` binary is not on $PATH.
    FileNotFoundError
        If *policy_path* does not exist.

    Usage::

        policy = DeclassPolicy()
        sink = SinkInfo(is_egress=True, destination="https://api.payment.com",
                        dest_class="authorized")
        ok = policy.is_authorized(Label.PAYMENT_KEY, sink)  # True
    """

    def __init__(
        self,
        policy_path: str | Path | None = None,
        *,
        engine: str = "opa",
    ) -> None:
        if engine != "opa":
            raise ValueError(
                f"DeclassPolicy only supports engine='opa', got '{engine}'. "
                "No hollow/builtin fallback is permitted for declassification — "
                "a real Rego engine is required."
            )

        _path = Path(policy_path) if policy_path else _DEFAULT_POLICY_PATH
        if not _path.is_file():
            raise FileNotFoundError(
                f"Declass policy file not found: {_path}"
            )

        self._policy_path = _path
        self._engine = engine

        # Verify OPA is available — RAISE if not (non-hollow gate)
        opa_path = shutil.which("opa")
        if opa_path is None:
            raise RuntimeError(
                "DeclassPolicy requires the 'opa' binary on $PATH. "
                "Install from https://openpolicyagent.org/downloads/ — "
                "declassification MUST use a real Rego engine; no hollow "
                "fallback is permitted."
            )
        self._opa_path = opa_path

        # Pre-flight: verify OPA can parse the policy
        self._verify_policy()

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def backend(self) -> str:
        """Which engine is in use. Always ``"opa"``."""
        return self._engine

    # ------------------------------------------------------------------
    # Public port (§2 contract: is_authorized(label, sink) -> bool)
    # ------------------------------------------------------------------

    def is_authorized(self, label: Label, sink: SinkInfo) -> bool:
        """Return True if *label* may flow to *sink* per the declassification policy.

        Short-circuit: if the sink is internal (is_egress=False), there is
        no data crossing the trust boundary, so authorization is always True.
        This avoids the OPA subprocess overhead for internal operations.

        All egress sinks are evaluated by the real OPA policy.
        On any OPA error the result is default-deny (fail-closed).
        """
        # Short-circuit: internal sinks never need declassification
        if not sink.is_egress:
            return True

        # Build the input for OPA evaluation
        input_json = self._build_input(label, sink)

        # Evaluate via OPA subprocess
        return self._opa_eval(input_json)

    # ------------------------------------------------------------------
    # OPA subprocess evaluation
    # ------------------------------------------------------------------

    def _build_input(self, label: Label, sink: SinkInfo) -> str:
        """Serialize label + sink as the JSON input for OPA."""
        payload = {
            "label": {
                "confidentiality": label.confidentiality,
                "integrity": label.integrity,
                "compartments": sorted(label.compartments),
            },
            "sink": {
                "is_egress": sink.is_egress,
                "destination": sink.destination,
                "dest_class": sink.dest_class,
            },
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))

    def _opa_eval(self, input_json: str) -> bool:
        """Run ``opa eval`` with the policy file and input JSON.

        Returns the boolean value of ``data.qadar.declass.authorized``.
        On any failure (subprocess crash, OPA unavailable, timeout,
        non-zero exit, unparseable output, missing query result)
        returns False — default-deny, fail-closed.

        Fail-closed is mandatory for a regulated deployment: a fail-open
        default (return True on OPA error) would let labeled data flow
        to an egress sink while the policy engine is dark.  Every
        exception that ``subprocess.run`` can raise is swallowed and
        converted to a deny, because the caller (``is_authorized``)
        cannot safely distinguish "OPA is transiently unreachable"
        from "OPA just crashed mid-evaluation".
        """
        try:
            result = subprocess.run(
                [
                    self._opa_path,
                    "eval",
                    "--v1-compatible",
                    "--format",
                    "json",
                    "--stdin-input",
                    "-d",
                    str(self._policy_path),
                    "data.qadar.declass.authorized",
                ],
                input=input_json,
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            # OPA binary gone, permission denied, timeout, or any other
            # subprocess-level failure — fail-closed (default deny).
            # Logged at debug rather than re-raised so that a flaky OPA
            # cannot crash the calling engine.
            import logging

            logging.getLogger(__name__).debug(
                "DeclassPolicy: OPA subprocess failed (%s); "
                "failing closed (deny)",
                exc,
            )
            return False

        if result.returncode != 0:
            # OPA failed — default deny
            return False

        try:
            parsed = json.loads(result.stdout)
        except json.JSONDecodeError:
            return False

        # Navigate: {"result": [{"expressions": [{"value": bool}]}]}
        try:
            value = parsed["result"][0]["expressions"][0]["value"]
        except (IndexError, KeyError, TypeError):
            return False

        if not isinstance(value, bool):
            return False

        return value

    def _verify_policy(self) -> None:
        """Pre-flight: verify OPA can parse the policy file.

        Uses ``opa check`` to catch syntax errors at construction time
        rather than at the first evaluation.
        """
        result = subprocess.run(
            [self._opa_path, "check", str(self._policy_path)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Declass policy file {self._policy_path} failed OPA check: "
                f"{result.stderr.strip()[:300]}"
            )

    def __repr__(self) -> str:
        return (
            f"DeclassPolicy(engine='{self._engine}', "
            f"policy='{self._policy_path.name}')"
        )

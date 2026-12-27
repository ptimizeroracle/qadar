"""Backward-compatible top-level ``qadar_core`` shim for unified ``qadar`` wheels.

Re-exports the compiled Rust PyO3 kernel from :mod:`qadar._native` so legacy
``import qadar_core`` callers work out of the box when only ``qadar`` is installed.
"""

from __future__ import annotations

from qadar._native import (
    __version__,
    evaluate_trace_json,
    keygen,
    payload_challenge_b64url_py,
    sign_attestation_json,
    sign_key_set_json,
    sign_receipt_json,
    verify_action_json,
    verify_attestation_json,
    verify_oidc_jwt_json,
    verify_receipt_json,
    verify_signed_key_set_json,
    verify_webauthn_json,
)

__all__ = [
    "__version__",
    "evaluate_trace_json",
    "keygen",
    "payload_challenge_b64url_py",
    "sign_attestation_json",
    "sign_key_set_json",
    "sign_receipt_json",
    "verify_action_json",
    "verify_attestation_json",
    "verify_oidc_jwt_json",
    "verify_receipt_json",
    "verify_signed_key_set_json",
    "verify_webauthn_json",
]

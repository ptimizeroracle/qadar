"""Internal native bridge loading the compiled ``qadar.qadar_core`` PyO3 module.

Resolves ``qadar.qadar_core`` cleanly in three installation layouts:
1. Standard wheel / in-package ``maturin develop`` layout.
2. In-tree checkout shadowing an installed wheel in ``site-packages`` (extends
   ``qadar.__path__`` to include the installed ``site-packages/qadar`` dir).
3. Editable or legacy top-level native ``qadar_core`` binary on ``sys.path``
   (strictly compiled extension binaries, never the purelib Python shim).
"""

from __future__ import annotations

import contextlib
import importlib
import importlib.machinery
import importlib.util
import site
import sys
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from qadar import qadar_core as _core


def _candidate_search_roots() -> list[Path]:
    raw_entries: list[str] = list(sys.path)
    if hasattr(site, "getsitepackages"):
        with contextlib.suppress(OSError):
            raw_entries.extend(site.getsitepackages())
    if getattr(site, "ENABLE_USER_SITE", False) and hasattr(site, "getusersitepackages"):
        with contextlib.suppress(OSError):
            user_site = site.getusersitepackages()
            if isinstance(user_site, str):
                raw_entries.append(user_site)

    roots: list[Path] = []
    seen: set[Path] = set()
    for entry in raw_entries:
        if not entry:
            continue
        candidate = Path(entry)
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved in seen or not resolved.is_dir():
            continue
        seen.add(resolved)
        roots.append(resolved)
    return roots


def _find_extension_file(directory: Path, stem: str) -> Path | None:
    for suffix in importlib.machinery.EXTENSION_SUFFIXES:
        candidate = directory / f"{stem}{suffix}"
        if candidate.is_file():
            return candidate
    return None


def _load_native() -> ModuleType:
    try:
        return importlib.import_module("qadar.qadar_core")
    except ModuleNotFoundError as first_exc:
        if first_exc.name not in {"qadar.qadar_core", "qadar_core"}:
            raise
        initial_error = first_exc

    qadar_pkg = sys.modules.get("qadar")
    local_pkg_dir = Path(__file__).resolve().parent
    roots = _candidate_search_roots()

    # Fallback 1: in-tree checkout shadowing an installed wheel in site-packages.
    pkg_path = getattr(qadar_pkg, "__path__", None)
    if isinstance(pkg_path, list):
        for root in roots:
            candidate_pkg_dir = root / "qadar"
            if not candidate_pkg_dir.is_dir():
                continue
            try:
                if candidate_pkg_dir.resolve() == local_pkg_dir:
                    continue
            except OSError:
                continue
            if _find_extension_file(candidate_pkg_dir, "qadar_core") is None:
                continue
            candidate_str = str(candidate_pkg_dir)
            if candidate_str not in pkg_path:
                pkg_path.append(candidate_str)
                importlib.invalidate_caches()
            try:
                return importlib.import_module("qadar.qadar_core")
            except ModuleNotFoundError:
                continue

    # Fallback 2: editable / top-level compiled extension binary (never qadar_core.py).
    for root in roots:
        ext_path = _find_extension_file(root, "qadar_core")
        if ext_path is None:
            continue
        spec = importlib.util.spec_from_file_location("qadar.qadar_core", ext_path)
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        sys.modules["qadar.qadar_core"] = module
        try:
            spec.loader.exec_module(module)
        except Exception:
            sys.modules.pop("qadar.qadar_core", None)
            raise
        if qadar_pkg is not None:
            qadar_pkg.qadar_core = module  # type: ignore[attr-defined]
        return module

    raise ImportError(
        "Compiled native module 'qadar.qadar_core' was not found. "
        "Install the unified 'qadar' wheel (`pip install .`) or run `maturin develop`."
    ) from initial_error


if not TYPE_CHECKING:
    _core = _load_native()

__version__: str = _core.__version__
evaluate_trace_json = _core.evaluate_trace_json
keygen = _core.keygen
payload_challenge_b64url_py = _core.payload_challenge_b64url_py
sign_attestation_json = _core.sign_attestation_json
sign_key_set_json = _core.sign_key_set_json
sign_receipt_json = _core.sign_receipt_json
verify_action_json = _core.verify_action_json
verify_attestation_json = _core.verify_attestation_json
verify_oidc_jwt_json = _core.verify_oidc_jwt_json
verify_receipt_json = _core.verify_receipt_json
verify_signed_key_set_json = _core.verify_signed_key_set_json
verify_webauthn_json = _core.verify_webauthn_json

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

"""Real Git working-tree hashing, command attestation, and Ed25519 key persistence.

Binds command execution (e.g. ``pytest``, linter, security scan) to a deterministic
SHA-256 digest of the repository working tree with fail-closed TOCTOU protection:

- Computes ``tree_hash_before = compute_git_tree_hash(repo_dir)``.
- Runs the command with ``cwd=repo_dir``.
- Computes ``tree_hash_after = compute_git_tree_hash(repo_dir)``.
- Mints a signed Ed25519 attestation ONLY if ``returncode == 0`` AND
  ``tree_hash_before == tree_hash_after``.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from qadar.pca import AttestationIssuer

_READ_CHUNK_BYTES = 65_536


@dataclass(frozen=True)
class AttestCommandResult:
    """Structured outcome of :func:`attest_command`."""

    passed: bool
    returncode: int
    tree_hash_before: str
    tree_hash_after: str
    mutated_during_run: bool
    stdout: str
    stderr: str
    attestation: dict[str, Any] | None


def _update_field(hasher: hashlib._Hash, data: bytes) -> None:
    """Feed a length-prefixed, NUL-delimited field into a SHA-256 hasher."""
    hasher.update(f"{len(data)}:".encode("ascii"))
    hasher.update(data)
    hasher.update(b"\x00")


def _sha256_file(file_path: Path) -> bytes:
    """Compute a streaming SHA-256 digest of a regular file's raw bytes."""
    file_hasher = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            file_hasher.update(chunk)
    return file_hasher.digest()


def _is_dot_git_path(rel_posix: str) -> bool:
    """Return True if a relative POSIX path refers to or lies inside ``.git``."""
    parts = rel_posix.split("/")
    return ".git" in parts


def _hash_directory_entries(root: Path, hasher: hashlib._Hash) -> None:
    """Deterministically hash all files and symlinks beneath ``root``, excluding ``.git``."""
    entries: list[tuple[str, Path, bool]] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname == ".git":
                continue
            dpath = current_dir / dname
            if dpath.is_symlink():
                rel = dpath.relative_to(root).as_posix()
                entries.append((rel, dpath, True))
            else:
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current_dir / fname
            rel = fpath.relative_to(root).as_posix()
            if _is_dot_git_path(rel):
                continue
            entries.append((rel, fpath, fpath.is_symlink()))

    entries.sort(key=lambda item: item[0])
    for rel_posix, full_path, is_symlink in entries:
        _update_field(hasher, rel_posix.encode("utf-8", errors="surrogateescape"))
        if is_symlink:
            _update_field(hasher, b"symlink")
            _update_field(hasher, os.fsencode(os.readlink(full_path)))
        else:
            _update_field(hasher, b"file")
            _update_field(hasher, _sha256_file(full_path))


def _parse_porcelain_z_paths(status_bytes: bytes) -> list[bytes]:
    """Extract unique sorted relative paths from ``git status --porcelain=v1 -z`` output."""
    if not status_bytes:
        return []
    tokens = status_bytes.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()

    paths: set[bytes] = set()
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        if len(entry) < 4:
            idx += 1
            continue
        xy = entry[:2]
        path_bytes = entry[3:]
        if path_bytes:
            paths.add(path_bytes)
        if xy[0:1] in (b"R", b"C") or xy[1:2] in (b"R", b"C"):
            if idx + 1 < len(tokens) and tokens[idx + 1]:
                paths.add(tokens[idx + 1])
            idx += 2
        else:
            idx += 1

    return sorted(paths)


def _try_hash_git_repo(repo_path: Path) -> str | None:
    """Hash a git working tree when ``git rev-parse HEAD`` succeeds; else return None."""
    try:
        head_proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_path),
            capture_output=True,
            check=False,
        )
    except FileNotFoundError:
        return None

    if head_proc.returncode != 0:
        return None

    head_sha = head_proc.stdout.strip()
    if not head_sha:
        return None

    toplevel_proc = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=str(repo_path),
        capture_output=True,
        check=False,
    )
    prefix_proc = subprocess.run(
        ["git", "rev-parse", "--show-prefix"],
        cwd=str(repo_path),
        capture_output=True,
        check=False,
    )
    status_proc = subprocess.run(
        ["git", "status", "--porcelain=v1", "-z", "-uall", "--", "."],
        cwd=str(repo_path),
        capture_output=True,
        check=False,
    )
    cached_proc = subprocess.run(
        ["git", "diff", "--cached", "--raw", "-z", "--", "."],
        cwd=str(repo_path),
        capture_output=True,
        check=False,
    )
    if (
        toplevel_proc.returncode != 0
        or prefix_proc.returncode != 0
        or status_proc.returncode != 0
        or cached_proc.returncode != 0
    ):
        return None

    toplevel = Path(os.fsdecode(toplevel_proc.stdout.strip()))
    prefix_bytes = prefix_proc.stdout.strip()
    status_bytes = status_proc.stdout
    cached_diff_bytes = cached_proc.stdout

    hasher = hashlib.sha256()
    hasher.update(b"qadar-tree-v1\x00git\x00")
    _update_field(hasher, head_sha)
    _update_field(hasher, prefix_bytes)
    _update_field(hasher, status_bytes)
    _update_field(hasher, cached_diff_bytes)

    for rel_bytes in _parse_porcelain_z_paths(status_bytes):
        rel_str = os.fsdecode(rel_bytes)
        if _is_dot_git_path(rel_str):
            continue
        full_path = toplevel / rel_str
        _update_field(hasher, rel_bytes)
        if full_path.is_symlink():
            _update_field(hasher, b"symlink")
            _update_field(hasher, os.fsencode(os.readlink(full_path)))
        elif full_path.is_file():
            _update_field(hasher, b"file")
            _update_field(hasher, _sha256_file(full_path))
        elif full_path.is_dir():
            _update_field(hasher, b"dir")
            _hash_directory_entries(full_path, hasher)
        else:
            _update_field(hasher, b"missing")

    return f"sha256:{hasher.hexdigest()}"


def compute_git_tree_hash(repo_dir: str | Path) -> str:
    """Compute a deterministic ``sha256:<64-hex>`` digest of a repository working tree.

    - Inside a git repository with at least one commit (``git rev-parse HEAD``
      succeeds), hashes ``HEAD`` + ``git status --porcelain=v1`` + staged diff
      metadata + sorted relative paths and raw byte contents of every
      modified, staged, or untracked non-ignored file (excluding ``.git/``).
    - In a plain directory or an empty git repo with no commits yet,
      deterministically hashes sorted relative paths and raw byte contents
      (excluding ``.git/``).

    Raises :class:`FileNotFoundError` if ``repo_dir`` does not exist, or
    :class:`ValueError` if ``repo_dir`` is not a directory.
    """
    repo_path = Path(repo_dir)
    if not repo_path.exists():
        raise FileNotFoundError(f"Repository directory does not exist: {repo_path}")
    if not repo_path.is_dir():
        raise ValueError(f"Repository path is not a directory: {repo_path}")

    git_digest = _try_hash_git_repo(repo_path)
    if git_digest is not None:
        return git_digest

    hasher = hashlib.sha256()
    hasher.update(b"qadar-tree-v1\x00dir\x00")
    _hash_directory_entries(repo_path, hasher)
    return f"sha256:{hasher.hexdigest()}"


def attest_command(
    cmd: Sequence[str],
    *,
    issuer: AttestationIssuer,
    predicate: str,
    entity_key: str,
    repo_dir: str | Path,
    run_id: str,
    seq: int = 1,
    ttl_seconds: int = 3600,
    now_epoch: int | None = None,
    nonce: str | None = None,
    action_hash: str = "",
    aud: str = "",
) -> AttestCommandResult:
    """Execute ``cmd`` in ``repo_dir`` and mint an Ed25519 attestation on clean pass.

    Fail-closed TOCTOU invariant: an attestation is minted ONLY when
    ``returncode == 0`` AND ``tree_hash_before == tree_hash_after``.
    """
    if isinstance(cmd, (str, bytes)):
        raise ValueError("cmd must be a sequence of argument strings, not a bare string")
    cmd_list = [str(part) for part in cmd]
    if not cmd_list:
        raise ValueError("cmd must be a non-empty command sequence")
    if not predicate or not predicate.strip():
        raise ValueError("predicate must be a non-empty string")
    if not entity_key or not entity_key.strip():
        raise ValueError("entity_key must be a non-empty string")
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")

    tree_hash_before = compute_git_tree_hash(repo_dir)
    completed = subprocess.run(
        cmd_list,
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    tree_hash_after = compute_git_tree_hash(repo_dir)
    mutated_during_run = tree_hash_before != tree_hash_after
    passed = completed.returncode == 0 and not mutated_during_run

    attestation: dict[str, Any] | None = None
    if passed:
        effective_now = int(time.time()) if now_epoch is None else int(now_epoch)
        effective_nonce = secrets.token_hex(16) if nonce is None else str(nonce)
        attestation = issuer.attest(
            predicate=predicate,
            entity_key=entity_key,
            state_hash=tree_hash_after,
            run_id=run_id,
            seq=seq,
            exp=effective_now + int(ttl_seconds),
            nonce=effective_nonce,
            action_hash=action_hash,
            aud=aud,
        )

    return AttestCommandResult(
        passed=passed,
        returncode=completed.returncode,
        tree_hash_before=tree_hash_before,
        tree_hash_after=tree_hash_after,
        mutated_during_run=mutated_during_run,
        stdout=completed.stdout,
        stderr=completed.stderr,
        attestation=attestation,
    )


def _validate_hex_key(raw: str, label: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) != 64:
        raise ValueError(f"{label} must be a 64-character hex string (32 bytes)")
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"{label} is not valid hex: {exc}") from exc
    return cleaned.lower()


def _validate_issuer_filename(issuer_id: str) -> str:
    if not issuer_id or not issuer_id.strip() or issuer_id != issuer_id.strip():
        raise ValueError("issuer_id must be a non-empty string without leading/trailing spaces")
    if (
        "/" in issuer_id
        or "\\" in issuer_id
        or "\x00" in issuer_id
        or issuer_id in {".", ".."}
        or ".." in issuer_id
    ):
        raise ValueError(f"issuer_id contains unsafe path characters: {issuer_id!r}")
    return issuer_id


def save_keypair(
    issuer_id: str,
    signing_key_hex: str,
    public_key_hex: str,
    out_dir: str | Path,
) -> tuple[Path, Path]:
    """Persist an Ed25519 keypair as ``<issuer_id>.key`` (0600) and ``<issuer_id>.pub``."""
    safe_issuer = _validate_issuer_filename(issuer_id)
    sk_hex = _validate_hex_key(signing_key_hex, "signing_key_hex")
    pk_hex = _validate_hex_key(public_key_hex, "public_key_hex")

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    key_path = out_path / f"{safe_issuer}.key"
    pub_path = out_path / f"{safe_issuer}.pub"

    key_payload = (
        json.dumps(
            {
                "issuer_id": safe_issuer,
                "public_key_hex": pk_hex,
                "signing_key_hex": sk_hex,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(key_path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(key_payload)
    finally:
        if os.name != "nt":
            os.chmod(key_path, 0o600)

    pub_path.write_text(f"{pk_hex}\n", encoding="utf-8")
    return key_path, pub_path


def load_issuer_from_key_file(issuer_id: str, key_path: str | Path) -> AttestationIssuer:
    """Load an :class:`AttestationIssuer` from a saved ``.key`` file."""
    if not issuer_id or not issuer_id.strip():
        raise ValueError("issuer_id must be a non-empty string")

    path = Path(key_path)
    if not path.exists():
        raise FileNotFoundError(f"Key file does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"Key path is not a file: {path}")

    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        raise ValueError(f"Key file is empty: {path}")

    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed JSON key file {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"Malformed key file {path}: expected JSON object")
        sk_raw = data.get("signing_key_hex")
        pk_raw = data.get("public_key_hex")
        if not isinstance(sk_raw, str) or not isinstance(pk_raw, str):
            raise ValueError(
                f"Malformed key file {path}: missing 'signing_key_hex' or 'public_key_hex'"
            )
        sk_hex = _validate_hex_key(sk_raw, "signing_key_hex")
        pk_hex = _validate_hex_key(pk_raw, "public_key_hex")
        return AttestationIssuer(
            issuer_id=issuer_id,
            signing_key_hex=sk_hex,
            public_key_hex=pk_hex,
        )

    sk_hex = _validate_hex_key(raw, "signing_key_hex")
    pk_hex = ""
    sibling_pub = path.with_suffix(".pub")
    if sibling_pub.is_file():
        pk_hex = _validate_hex_key(sibling_pub.read_text(encoding="utf-8"), "public_key_hex")
    return AttestationIssuer(
        issuer_id=issuer_id,
        signing_key_hex=sk_hex,
        public_key_hex=pk_hex,
    )

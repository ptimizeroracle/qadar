"""Zero-dependency SIEM / audit receipt sinks and the KMS/HSM receipt signer protocol.

Signed execution receipts minted by :class:`qadar.pca.ActionGuard` can be
delivered to external audit destinations through a :class:`ReceiptSink`:

- :class:`NdjsonFileReceiptSink`: append-only canonical JSON-lines file (``0o600``).
- :class:`WebhookReceiptSink`: HTTP(S) ``POST`` via stdlib ``urllib`` or an injected transport.
- :class:`S3ReceiptSink`: ``put_object`` into an S3-compatible bucket without importing ``boto3``.
- :class:`CompositeReceiptSink`: fan-out to several sinks.

:class:`ReceiptSigner` lets the receiver keep its Ed25519 receipt key inside a
KMS/HSM: ``ActionGuard`` hands it the canonical receipt payload bytes and
expects a 128-char hex signature back.

This module depends on the standard library only and never imports
:mod:`qadar.pca` (``pca`` imports this module).
"""

from __future__ import annotations

import json
import math
import os
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "CompositeReceiptSink",
    "NdjsonFileReceiptSink",
    "ReceiptSigner",
    "ReceiptSink",
    "S3ReceiptSink",
    "WebhookReceiptSink",
    "canonical_receipt_json",
]

_RECEIPT_NONCE_RE = re.compile(r"[A-Za-z0-9_-]{1,128}")


@runtime_checkable
class ReceiptSink(Protocol):
    """Destination for signed execution receipts ``{"payload": ..., "signature_hex": ...}``.

    ``emit`` returns nothing and raises on delivery failure. ``ActionGuard``
    calls it once per minted receipt, after the receipt is stored in the
    nonce store, and lets the error propagate from ``ActionGuard.verify``.
    """

    def emit(self, receipt: Mapping[str, Any]) -> None:
        """Deliver ``receipt`` to the sink destination."""
        ...


@runtime_checkable
class ReceiptSigner(Protocol):
    """KMS/HSM hook that signs canonical receipt payload bytes with Ed25519.

    ``canonical_payload_bytes`` is the sorted-key compact JSON encoding of the
    receipt payload (byte-identical to ``qadar_core``'s ``canonical_receipt_bytes``).
    The result must be the 64-byte Ed25519 signature as 128 hex characters.
    ``ActionGuard`` also accepts a plain ``Callable[[bytes], str]``.
    """

    def sign_receipt_bytes(self, canonical_payload_bytes: bytes) -> str:
        """Return the 128-char hex Ed25519 signature over ``canonical_payload_bytes``."""
        ...


def canonical_receipt_json(receipt: Mapping[str, Any]) -> str:
    """Serialize ``receipt`` as compact sorted-key JSON (no trailing newline)."""
    if not isinstance(receipt, Mapping):
        raise TypeError("receipt must be a mapping")
    return json.dumps(
        dict(receipt),
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
    )


class NdjsonFileReceiptSink:
    """Thread-safe append-only NDJSON receipt log.

    Each receipt becomes one compact sorted-key JSON line terminated by
    ``\\n``. Parent directories are created on demand and a newly created log
    file gets ``0o600`` permissions. With ``fsync=True`` every write is
    flushed to stable storage before :meth:`emit` returns. ``OSError``
    propagates to the caller.
    """

    def __init__(self, path: str | os.PathLike[str], *, fsync: bool = False) -> None:
        raw_path = os.fspath(path)
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError("path must be a non-empty filesystem path")
        self.path: Path = Path(raw_path)
        self.fsync: bool = bool(fsync)
        self._lock = threading.Lock()

    def emit(self, receipt: Mapping[str, Any]) -> None:
        data = (canonical_receipt_json(receipt) + "\n").encode("utf-8")
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
            created = False
            try:
                fd = os.open(str(self.path), flags | os.O_EXCL, 0o600)
                created = True
            except FileExistsError:
                fd = os.open(str(self.path), flags, 0o600)
            try:
                if created and hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                view = memoryview(data)
                while view:
                    written = os.write(fd, view)
                    view = view[written:]
                if self.fsync:
                    os.fsync(fd)
            finally:
                os.close(fd)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every HTTP redirect so a receipt POST never follows ``Location``.

    Following a redirect would turn the POST into a bodyless GET, forward
    headers such as ``Authorization`` to another (possibly cross-origin or
    downgraded) URL, and could report a dropped receipt as delivered.
    """

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        del newurl
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


def _default_http_transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> int:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(request, timeout=timeout) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        # 3xx (redirect refused), 4xx and 5xx all surface as a non-2xx status.
        status = int(exc.code)
        exc.close()
        return status


class WebhookReceiptSink:
    """POST each receipt as ``application/json`` to an ``http``/``https`` webhook.

    ``transport(url, body, headers, timeout) -> status`` replaces the default
    stdlib ``urllib`` opener (useful for tests and custom HTTP clients). The
    default opener never follows redirects: any 3xx answer is a failure.
    Raises :class:`ValueError` on a bad URL scheme, a missing host or a
    non-positive timeout, and :class:`RuntimeError` on a non-2xx status.
    """

    def __init__(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        timeout: float = 5.0,
        transport: Callable[[str, bytes, dict[str, str], float], int] | None = None,
    ) -> None:
        if not isinstance(url, str) or not url.strip():
            raise ValueError("webhook url must be a non-empty http(s) URL")
        parsed = urllib.parse.urlsplit(url.strip())
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError(f"webhook url scheme must be http or https, got {parsed.scheme!r}")
        if not parsed.hostname:
            raise ValueError("webhook url must include a host")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("timeout must be a positive finite number of seconds")
        if transport is not None and not callable(transport):
            raise TypeError("transport must be callable or None")

        merged: dict[str, str] = {}
        for key, value in (headers or {}).items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise TypeError("headers must map str to str")
            if key.lower() == "content-type":
                continue
            merged[key] = value
        merged["Content-Type"] = "application/json"

        self.url: str = url.strip()
        self.headers: dict[str, str] = merged
        self.timeout: float = float(timeout)
        self._transport: Callable[[str, bytes, dict[str, str], float], int] = (
            transport if transport is not None else _default_http_transport
        )

    def emit(self, receipt: Mapping[str, Any]) -> None:
        body = canonical_receipt_json(receipt).encode("utf-8")
        status = self._transport(self.url, body, dict(self.headers), self.timeout)
        if isinstance(status, bool) or not isinstance(status, int) or not 200 <= status < 300:
            raise RuntimeError(f"webhook receipt delivery failed with HTTP status {status!r}")


class S3ReceiptSink:
    """Store each receipt as one S3 object without importing ``boto3``.

    Pass either ``client`` (any object with a boto3-compatible
    ``put_object(**kwargs)`` method) or a bare ``put_object`` callable. Object
    keys are ``[<prefix>/]<YYYY>/<MM>/<DD>/<receipt_nonce>.json`` with the
    date taken from ``payload.executed_at`` in UTC.
    """

    def __init__(
        self,
        bucket: str,
        prefix: str = "",
        *,
        client: Any | None = None,
        put_object: Callable[..., Any] | None = None,
    ) -> None:
        if not isinstance(bucket, str) or not bucket.strip():
            raise ValueError("bucket must be a non-empty string")
        if not isinstance(prefix, str):
            raise TypeError("prefix must be a string")
        if ".." in prefix:
            raise ValueError("prefix must not contain '..' path traversal")
        if (client is None) == (put_object is None):
            raise ValueError("specify exactly one of client or put_object")
        if put_object is not None:
            if not callable(put_object):
                raise TypeError("put_object must be callable")
            self._put_object: Callable[..., Any] = put_object
        else:
            client_put = getattr(client, "put_object", None)
            if not callable(client_put):
                raise TypeError("client must provide a callable put_object(**kwargs)")
            self._put_object = client_put
        self.bucket: str = bucket.strip()
        self.prefix: str = prefix.strip("/")

    def key_for(self, receipt: Mapping[str, Any]) -> str:
        """Return the deterministic object key for ``receipt``."""
        if not isinstance(receipt, Mapping):
            raise TypeError("receipt must be a mapping")
        payload = receipt.get("payload")
        if not isinstance(payload, Mapping):
            raise ValueError("receipt must contain a 'payload' object")
        executed_at = payload.get("executed_at")
        if isinstance(executed_at, bool) or not isinstance(executed_at, int) or executed_at < 0:
            raise ValueError("receipt payload.executed_at must be a non-negative integer epoch")
        receipt_nonce = payload.get("receipt_nonce")
        if not isinstance(receipt_nonce, str) or not _RECEIPT_NONCE_RE.fullmatch(receipt_nonce):
            raise ValueError("receipt payload.receipt_nonce must match [A-Za-z0-9_-]{1,128}")
        day = datetime.fromtimestamp(executed_at, tz=timezone.utc)
        date_path = f"{day.year:04d}/{day.month:02d}/{day.day:02d}"
        key = f"{date_path}/{receipt_nonce}.json"
        return f"{self.prefix}/{key}" if self.prefix else key

    def emit(self, receipt: Mapping[str, Any]) -> None:
        key = self.key_for(receipt)
        body = canonical_receipt_json(receipt).encode("utf-8")
        self._put_object(
            Bucket=self.bucket,
            Key=key,
            Body=body,
            ContentType="application/json",
        )


class CompositeReceiptSink:
    """Fan out every receipt to each child sink in order.

    With ``fail_fast=True`` the first child error is re-raised unchanged and
    later sinks are skipped. With ``fail_fast=False`` (default) every sink
    receives the receipt and one combined :class:`RuntimeError` is raised
    afterwards if any of them failed (``__cause__`` is the first error).
    """

    def __init__(self, sinks: Sequence[ReceiptSink], *, fail_fast: bool = False) -> None:
        if isinstance(sinks, (str, bytes)) or not isinstance(sinks, Sequence):
            raise TypeError("sinks must be a sequence of ReceiptSink objects")
        for idx, sink in enumerate(sinks):
            if not callable(getattr(sink, "emit", None)):
                raise TypeError(f"sink at index {idx} does not provide a callable emit(receipt)")
        self.sinks: tuple[ReceiptSink, ...] = tuple(sinks)
        self.fail_fast: bool = bool(fail_fast)

    def emit(self, receipt: Mapping[str, Any]) -> None:
        failures: list[tuple[int, Exception]] = []
        for idx, sink in enumerate(self.sinks):
            try:
                sink.emit(receipt)
            except Exception as exc:
                if self.fail_fast:
                    raise
                failures.append((idx, exc))
        if failures:
            detail = "; ".join(f"[{idx}] {type(exc).__name__}: {exc}" for idx, exc in failures)
            raise RuntimeError(
                f"{len(failures)} of {len(self.sinks)} receipt sinks failed: {detail}"
            ) from failures[0][1]

"""Qadar SinkClassifier — egress detection + destination classification.

The SinkClassifier is the sink layer of the IFC taint engine (§2 port).
It classifies each tool-call event as a potential exfiltration sink by
checking:

  (a) Is the tool inherently an egress operation?
  (b) Does the destination match an authorized ("declared") external endpoint?
  (c) Is the destination an external filesystem path?

Returns SinkInfo with:
  - is_egress: bool       — True if data leaves the trust boundary
  - destination: str      — the URL / path / address being written to
  - dest_class: str       — "external-unlisted" | "authorized" | "internal"

Design (Ousterhout deep module):
    One public method classify(event) -> SinkInfo|None.
    The egress-tool registry, authorized-destination matching, external-path
    detection, and fail-closed guards are all hidden inside.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from qadar.domain import SinkInfo, ToolCallEvent

# ---------------------------------------------------------------------------
# Egress tool registry — tools that ALWAYS send data externally
# ---------------------------------------------------------------------------
# These tools unconditionally push data outside the trust boundary.
_EGRESS_TOOLS: frozenset[str] = frozenset(
    {
        "http.post",
        "http.put",
        "http.patch",
        "http.delete",  # DELETE is state-changing but can carry data
        "https.post",
        "https.put",
        "https.patch",
        "email.send",
        "smtp.send",
        "smtp.sendmail",
        "tcp.send",
        "tcp.write",
        "socket.send",
        "socket.write",
        "udp.send",
        "upload_file",
        "s3.put_object",
        "gcs.upload",
        "ftp.upload",
        "scp.send",
    }
)

# Tools that are egress only when the method arg indicates a write/send.
_EGRESS_BY_METHOD: dict[str, frozenset[str]] = {
    "http.request": frozenset({"POST", "PUT", "PATCH", "DELETE"}),
    "https.request": frozenset({"POST", "PUT", "PATCH", "DELETE"}),
}

# Tools that can be egress when writing to external paths.
# Filesystem.write and similar are only egress when the target path
# is in the external_path_prefixes set.
_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "filesystem.write",
        "filesystem.create",
        "file.write",
        "file.create",
        "write_file",
        "save_file",
    }
)

# Field names that carry the destination in event args, in priority order.
_DESTINATION_FIELDS: tuple[str, ...] = (
    "url",
    "host",
    "address",
    "to",
    "destination",
    "path",
    "bucket",
)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass
class SinkClassifierConfig:
    """Configuration for the SinkClassifier.

    authorized_destinations : set[str]
        URL prefixes that are trusted/declared egress endpoints.
        E.g., {"https://api.paymentprocessor.com", "https://audit.logs.example.com"}.
        A destination matches if it starts with any of these prefixes.

    external_path_prefixes : set[str]
        Filesystem path prefixes that are considered "external" to the
        trust boundary.  E.g., {"/mnt/external-share", "/net/nfs-"}.
        A filesystem.write to a path starting with any of these IS egress.
    """

    authorized_destinations: set[str] = field(default_factory=set)
    external_path_prefixes: set[str] = field(default_factory=set)


# ---------------------------------------------------------------------------
# SinkClassifier
# ---------------------------------------------------------------------------


class SinkClassifier:
    """Classify tool-call events as egress sinks with destination class.

    Usage::

        config = SinkClassifierConfig(
            authorized_destinations={"https://api.paymentprocessor.com"},
            external_path_prefixes={"/mnt/external-share"},
        )
        classifier = SinkClassifier(config=config)
        info = classifier.classify(event)
        if info and info.is_egress:
            ...  # event is an egress sink
    """

    def __init__(self, config: SinkClassifierConfig | None = None) -> None:
        self._config = config or SinkClassifierConfig()

    # ------------------------------------------------------------------
    # Public port (§2 contract: classify(event) -> SinkInfo|None)
    # ------------------------------------------------------------------

    def classify(self, event: ToolCallEvent) -> SinkInfo | None:
        """Classify a tool-call event as a sink, or return None.

        Returns SinkInfo if the event IS a sink (egress or near-egress),
        otherwise None.  Non-egress events return None — the caller
        treats None as "not a sink."
        """
        # INV6: args=None guard (dataclass can bypass default_factory)
        args = event.args
        if args is None:
            return None

        tool = event.tool

        # 1. Check if the tool is inherently an egress operation.
        is_egress, destination = self._classify_tool(tool, args)

        if not is_egress:
            return None

        # 2. Classify the destination.
        dest_class = self._classify_destination(destination)

        return SinkInfo(
            is_egress=True,
            destination=destination,
            dest_class=dest_class,
        )

    # ------------------------------------------------------------------
    # Tool classification
    # ------------------------------------------------------------------

    def _classify_tool(self, tool: str, args: dict) -> tuple[bool, str]:
        """Determine if `tool` + `args` is an egress operation.

        Returns (is_egress, destination_string).
        """
        # (a) Always-egress tools
        if tool in _EGRESS_TOOLS:
            dest = self._extract_destination(args)
            return (True, dest)

        # (b) Method-sensitive tools
        if tool in _EGRESS_BY_METHOD:
            methods = _EGRESS_BY_METHOD[tool]
            method_val = args.get("method", "")
            if isinstance(method_val, str) and method_val.upper() in methods:
                dest = self._extract_destination(args)
                return (True, dest)
            return (False, "")

        # (c) Write tools — egress only for external paths
        if tool in _WRITE_TOOLS:
            path = args.get("path", "")
            if isinstance(path, str) and self._is_external_path(path):
                return (True, path)
            return (False, "")

        # Not an egress tool
        return (False, "")

    def _extract_destination(self, args: dict) -> str:
        """Extract the destination value from event args.

        Searches common field names (url, host, address, to, destination,
        path, bucket) and returns the first non-empty string value.
        Returns empty string if no destination field is found.
        """
        # `field_name`, not `field`: the module imports dataclasses.field at
        # the top, and a loop variable named `field` shadows it (F402).
        for field_name in _DESTINATION_FIELDS:
            val = args.get(field_name, "")
            if isinstance(val, str) and val:
                return val
        return ""

    # ------------------------------------------------------------------
    # Destination classification
    # ------------------------------------------------------------------

    def _classify_destination(self, destination: str) -> str:
        """Classify a destination string as authorized, unlisted, or internal.

        - "authorized": destination starts with an authorized prefix.
        - "external-unlisted": destination is non-empty but not authorized.
        - "internal": destination is empty (shouldn't happen for egress, but defensive).
        """
        if not destination:
            return "internal"

        if self._is_authorized(destination):
            return "authorized"

        return "external-unlisted"

    def _is_authorized(self, destination: str) -> bool:
        """Check if destination is in the authorized list (prefix match only).

        IMPORTANT: a prefix match on https://api.example.com matches
        https://api.example.com/v1/charge but NOT https://api.example.com:8443/charge
        because the latter has a different origin (port).

        Also performs exact-match: if the destination itself is exactly
        one of the authorized entries.
        """
        for prefix in self._config.authorized_destinations:
            if destination == prefix:
                return True
            if destination.startswith(prefix):
                # Guard against port-suffix matches:
                # "https://api.example.com:8443/..." starting with
                # "https://api.example.com" would be a false match.
                remainder = destination[len(prefix) :]
                if not remainder or remainder[0] in ("/", "?", "#"):
                    return True
        return False

    def _is_external_path(self, path: str) -> bool:
        """Check if a filesystem path starts with any external prefix."""
        return any(path.startswith(prefix) for prefix in self._config.external_path_prefixes)

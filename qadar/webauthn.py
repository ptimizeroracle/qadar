"""Hardware WebAuthn / Touch ID approval server for Qadar PCAA v0.2.

Zero-dependency (Python standard library only) implementation of:
- Canonical ``AttestationPayload`` serialization matching ``docs/SPEC.md`` §2.2
- Deterministic WebAuthn challenge derivation:
  ``base64url_nopad(SHA-256(canonical_payload_bytes(payload)))``
- Strict P-256 SubjectPublicKeyInfo (SPKI) DER -> uncompressed 65-byte SEC1
  public key hex extraction (``04 || x || y``)
- Localhost ``ThreadingHTTPServer`` serving a self-contained Touch ID / Passkey
  registration & approval UI plus JSON API endpoints (``/api/challenge``,
  ``/api/register``, ``/api/approve``) that assemble a PCAA
  ``webauthn-es256`` ``SignedAttestation`` envelope and unblock CLI callers.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import hmac
import html
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

# Fixed 26-byte ASN.1 DER SubjectPublicKeyInfo prefix for an EC P-256
# (OID 1.2.840.10045.2.1 / prime256v1 OID 1.2.840.10045.3.1.7) uncompressed key:
#   30 59                                 SEQUENCE (89 bytes)
#     30 13                               SEQUENCE (19 bytes, AlgorithmIdentifier)
#       06 07 2a 86 48 ce 3d 02 01        OID id-ecPublicKey
#       06 08 2a 86 48 ce 3d 03 01 07     OID prime256v1 (secp256r1 / P-256)
#     03 42 00                            BIT STRING (66 bytes, 0 unused bits)
# Followed by 65 bytes of uncompressed SEC1 point: 0x04 || x (32B) || y (32B).
_P256_SPKI_DER_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
_P256_SPKI_DER_LENGTH = 91
_SEC1_UNCOMPRESSED_PREFIX = 0x04
_SEC1_UNCOMPRESSED_LENGTH = 65
_MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB fail-closed cap


@dataclass(frozen=True)
class RegisteredCredential:
    """Validated P-256 WebAuthn credential registered via ``POST /api/register``."""

    credential_id: str
    public_key_spki_b64url: str
    public_key_sec1_hex: str
    registered_at_epoch: int = field(default_factory=lambda: int(time.time()))


def canonical_payload_bytes(payload: dict[str, Any]) -> bytes:
    """Return deterministic sorted-key compact UTF-8 JSON bytes per SPEC.md §2.2."""
    if not isinstance(payload, dict):
        raise TypeError("payload must be a dict")
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_webauthn_challenge(payload: dict[str, Any]) -> str:
    """Compute unpadded base64url(SHA-256(canonical_payload_bytes(payload))).

    Cryptographically binds a physical Touch ID / YubiKey WebAuthn tap to the
    exact canonical ``AttestationPayload``.
    """
    digest = hashlib.sha256(canonical_payload_bytes(payload)).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def build_approval_payload(
    issuer: str,
    predicate: str,
    entity_key: str,
    state_hash: str,
    run_id: str,
    seq: int,
    exp: int,
    nonce: str | None = None,
    action_hash: str = "",
) -> dict[str, Any]:
    """Build the canonical 10-field ``AttestationPayload`` per SPEC.md §2.1."""
    if not isinstance(issuer, str) or not issuer.strip():
        raise ValueError("issuer must be a non-empty string")
    if not isinstance(predicate, str) or not predicate.strip():
        raise ValueError("predicate must be a non-empty string")
    if not isinstance(entity_key, str) or not entity_key.strip():
        raise ValueError("entity_key must be a non-empty string")
    if not isinstance(state_hash, str):
        raise ValueError("state_hash must be a string")
    if not isinstance(run_id, str):
        raise ValueError("run_id must be a string")
    if not isinstance(action_hash, str):
        raise ValueError("action_hash must be a string")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise ValueError("seq must be a non-negative integer")
    if isinstance(exp, bool) or not isinstance(exp, int) or exp < 0:
        raise ValueError("exp must be a non-negative integer")

    if nonce is None:
        resolved_nonce = secrets.token_hex(16)
    else:
        if not isinstance(nonce, str) or not nonce.strip():
            raise ValueError("nonce must be a non-empty string")
        resolved_nonce = nonce

    return {
        "action_hash": action_hash,
        "entity_key": entity_key,
        "exp": exp,
        "issuer": issuer,
        "nonce": resolved_nonce,
        "predicate": predicate,
        "run_id": run_id,
        "seq": seq,
        "state_hash": state_hash,
        "status": "ok",
    }


def _decode_b64url_strict(raw: str) -> bytes:
    """Decode base64url (padded or unpadded) strictly, raising ``ValueError``."""
    if not isinstance(raw, str):
        raise ValueError("encoded public key must be a string")
    stripped = raw.strip()
    if not stripped:
        raise ValueError("encoded public key must be non-empty")
    if len(stripped) % 4 == 1:
        raise ValueError("invalid base64url length")
    padded = stripped + ("=" * (-len(stripped) % 4))
    standard_b64 = padded.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(standard_b64.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError(f"invalid base64url encoding: {exc}") from exc


def extract_cose_es256_pubkey_sec1(cose_key_or_spki_b64url: str) -> str:
    """Extract an uncompressed 65-byte SEC1 P-256 public key hex (``04||x||y``).

    Validates the standard WebAuthn ``getPublicKey()`` P-256 SubjectPublicKeyInfo
    (SPKI) DER prefix, exact 91-byte length, and uncompressed ``0x04`` point tag.
    Fails closed with ``ValueError`` on malformed, truncated, wrong-OID, or
    non-uncompressed keys.
    """
    der_bytes = _decode_b64url_strict(cose_key_or_spki_b64url)
    if len(der_bytes) != _P256_SPKI_DER_LENGTH:
        raise ValueError(
            f"invalid P-256 SPKI DER length: expected {_P256_SPKI_DER_LENGTH} bytes, "
            f"got {len(der_bytes)}"
        )
    if der_bytes[: len(_P256_SPKI_DER_PREFIX)] != _P256_SPKI_DER_PREFIX:
        raise ValueError("invalid P-256 SPKI DER prefix or unsupported key algorithm/OID")

    sec1_bytes = der_bytes[len(_P256_SPKI_DER_PREFIX) :]
    if len(sec1_bytes) != _SEC1_UNCOMPRESSED_LENGTH or sec1_bytes[0] != _SEC1_UNCOMPRESSED_PREFIX:
        raise ValueError("expected uncompressed 65-byte SEC1 P-256 public key (0x04 prefix)")

    return sec1_bytes.hex()


def _parse_nonempty_hex(value: Any, field_name: str) -> str:
    """Validate a non-empty hexadecimal string and return normalized lowercase hex."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty hex string")
    stripped = value.strip()
    try:
        decoded = bytes.fromhex(stripped)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be valid hex: {exc}") from exc
    if not decoded or len(stripped) != len(decoded) * 2:
        raise ValueError(f"{field_name} must contain only hex characters with even length")
    return decoded.hex()


def _render_approval_html(rp_name: str) -> str:
    """Render the self-contained Touch ID / Passkey registration & approval UI."""
    escaped_rp_name = html.escape(rp_name, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{escaped_rp_name}</title>
  <style>
    :root {{
      color-scheme: light dark;
      --bg: #0b1020;
      --card: #121a30;
      --border: #253152;
      --text: #e6ecff;
      --muted: #93a3c7;
      --accent: #4f8cff;
      --ok: #22c55e;
      --err: #ef4444;
    }}
    body {{
      margin: 0;
      padding: 2rem 1rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      display: flex;
      justify-content: center;
    }}
    main {{
      width: 100%;
      max-width: 720px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.5rem 2rem;
      box-sizing: border-box;
    }}
    h1 {{ margin: 0 0 0.25rem; font-size: 1.35rem; }}
    p.sub {{ margin: 0 0 1.25rem; color: var(--muted); font-size: 0.92rem; }}
    pre {{
      background: rgba(0, 0, 0, 0.35);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.9rem;
      overflow-x: auto;
      font-size: 0.82rem;
      line-height: 1.45;
    }}
    label {{ display: block; margin-top: 0.9rem; font-size: 0.85rem; color: var(--muted); }}
    input {{
      width: 100%;
      box-sizing: border-box;
      margin-top: 0.3rem;
      padding: 0.55rem 0.7rem;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: rgba(0, 0, 0, 0.25);
      color: var(--text);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.85rem;
    }}
    .actions {{ display: flex; gap: 0.75rem; margin-top: 1.25rem; flex-wrap: wrap; }}
    button {{
      border: none;
      border-radius: 8px;
      padding: 0.7rem 1.1rem;
      font-size: 0.92rem;
      font-weight: 600;
      cursor: pointer;
    }}
    button.primary {{ background: var(--accent); color: #fff; }}
    button.secondary {{ background: #263457; color: var(--text); }}
    #status {{
      margin-top: 1rem;
      padding: 0.75rem 0.9rem;
      border-radius: 8px;
      border: 1px solid var(--border);
      font-size: 0.88rem;
      white-space: pre-wrap;
      word-break: break-word;
    }}
    #status.ok {{ border-color: var(--ok); color: var(--ok); }}
    #status.err {{ border-color: var(--err); color: var(--err); }}
  </style>
</head>
<body>
  <main>
    <h1>{escaped_rp_name}</h1>
    <p class="sub">Hardware-backed Touch ID / Passkey approval bound to the canonical PCAA payload.</p>

    <pre id="payload-view">Loading challenge...</pre>

    <label for="kid-input">Key ID (kid)</label>
    <input id="kid-input" type="text" placeholder="touchid-key-1" />

    <label for="cred-input">Credential ID (optional, auto-filled after registration)</label>
    <input id="cred-input" type="text" placeholder="base64url credential ID" />

    <div class="actions">
      <button id="register-btn" class="secondary" type="button">1. Register Touch ID / Passkey</button>
      <button id="approve-btn" class="primary" type="button">2. Approve with Touch ID / Passkey</button>
    </div>

    <div id="status">Ready.</div>
  </main>

  <script>
    const RP_NAME = {json.dumps(rp_name)};
    let challengeData = null;

    function setStatus(message, kind) {{
      const el = document.getElementById("status");
      el.textContent = message;
      el.className = kind || "";
    }}

    function b64urlToBytes(b64url) {{
      const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
      const bin = atob(padded);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return bytes;
    }}

    function bytesToB64url(buf) {{
      const bytes = new Uint8Array(buf);
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
    }}

    function bytesToHex(buf) {{
      const bytes = new Uint8Array(buf);
      return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    }}

    async function loadChallenge() {{
      const res = await fetch("/api/challenge", {{ cache: "no-store" }});
      if (!res.ok) throw new Error("Failed to load challenge: HTTP " + res.status);
      challengeData = await res.json();
      document.getElementById("payload-view").textContent = JSON.stringify(
        {{
          challenge: challengeData.challenge,
          rpId: challengeData.rpId,
          payload: challengeData.payload
        }},
        null,
        2
      );
      if (challengeData.credentialId) {{
        document.getElementById("cred-input").value = challengeData.credentialId;
      }}
      if (!document.getElementById("kid-input").value && challengeData.payload && challengeData.payload.issuer) {{
        document.getElementById("kid-input").value = challengeData.payload.issuer;
      }}
    }}

    async function registerPasskey() {{
      if (!challengeData) await loadChallenge();
      setStatus("Waiting for Touch ID / Passkey registration...", "");
      const userId = new Uint8Array(16);
      crypto.getRandomValues(userId);
      const regChallenge = new Uint8Array(32);
      crypto.getRandomValues(regChallenge);
      const issuer = (challengeData.payload && challengeData.payload.issuer) || "qadar-approver";

      const credential = await navigator.credentials.create({{
        publicKey: {{
          challenge: regChallenge,
          rp: {{ id: challengeData.rpId, name: RP_NAME }},
          user: {{ id: userId, name: issuer, displayName: issuer }},
          pubKeyCredParams: [{{ type: "public-key", alg: -7 }}],
          authenticatorSelection: {{
            userVerification: "required",
            residentKey: "preferred"
          }},
          timeout: 60000,
          attestation: "none"
        }}
      }});

      if (!credential || !credential.response || typeof credential.response.getPublicKey !== "function") {{
        throw new Error("Browser did not return SPKI public key via getPublicKey()");
      }}
      const spkiBuf = credential.response.getPublicKey();
      if (!spkiBuf) throw new Error("getPublicKey() returned null");

      const credentialId = bytesToB64url(credential.rawId);
      const publicKeySpkiB64Url = bytesToB64url(spkiBuf);

      const res = await fetch("/api/register", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{ credentialId, publicKeySpkiB64Url }})
      }});
      const body = await res.json();
      if (!res.ok) throw new Error(body.error || ("Registration failed: HTTP " + res.status));

      document.getElementById("cred-input").value = body.credentialId;
      challengeData.credentialId = body.credentialId;
      setStatus("Registered! SEC1 P-256 public key:\\n" + body.publicKeySec1Hex, "ok");
    }}

    async function approvePayload() {{
      if (!challengeData) await loadChallenge();
      setStatus("Touch your sensor or security key to approve...", "");

      const credId = document.getElementById("cred-input").value.trim();
      const kid = document.getElementById("kid-input").value.trim() || credId || "webauthn-key";

      const publicKeyOpts = {{
        challenge: b64urlToBytes(challengeData.challenge),
        rpId: challengeData.rpId,
        userVerification: "required",
        timeout: 60000
      }};
      if (credId) {{
        publicKeyOpts.allowCredentials = [{{ type: "public-key", id: b64urlToBytes(credId) }}];
      }}

      const assertion = await navigator.credentials.get({{ publicKey: publicKeyOpts }});
      if (!assertion || !assertion.response) {{
        throw new Error("No assertion returned by authenticator");
      }}

      const authenticatorDataHex = bytesToHex(assertion.response.authenticatorData);
      const signatureHex = bytesToHex(assertion.response.signature);
      const clientDataJSON = new TextDecoder("utf-8").decode(assertion.response.clientDataJSON);

      const res = await fetch("/api/approve", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{
          authenticatorDataHex,
          clientDataJSON,
          signatureHex,
          kid
        }})
      }});
      const body = await res.json();
      if (!res.ok) throw new Error(body.error || ("Approval rejected: HTTP " + res.status));

      setStatus("Approved! Signed PCAA webauthn-es256 envelope submitted.", "ok");
    }}

    document.getElementById("register-btn").addEventListener("click", () => {{
      registerPasskey().catch((err) => setStatus("Error: " + err.message, "err"));
    }});
    document.getElementById("approve-btn").addEventListener("click", () => {{
      approvePayload().catch((err) => setStatus("Error: " + err.message, "err"));
    }});

    loadChallenge().catch((err) => setStatus("Error: " + err.message, "err"));
  </script>
</body>
</html>
"""


class WebAuthnApprovalServer:
    """Zero-dependency localhost HTTP server for Touch ID / WebAuthn PCAA approvals.

    Serves a self-contained browser UI at ``GET /`` and JSON endpoints:
    - ``GET /api/challenge``: returns payload, SHA-256 base64url challenge,
      ``rpId``, and optional ``credentialId``.
    - ``POST /api/register``: validates P-256 SPKI DER and extracts uncompressed
      SEC1 public key hex (``04...``).
    - ``POST /api/approve``: validates assertion fields and ``clientDataJSON``
      (``type == "webauthn.get"`` and constant-time challenge match), builds the
      ``alg: "webauthn-es256"`` ``SignedAttestation`` envelope, and signals
      :meth:`wait_for_approval`.
    """

    def __init__(
        self,
        payload: dict[str, Any],
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        rp_id: str = "localhost",
        rp_name: str = "Qadar Hardware Approval",
        credential_id: str | None = None,
    ) -> None:
        if not isinstance(payload, dict):
            raise TypeError("payload must be a dict")
        if not isinstance(host, str) or not host.strip():
            raise ValueError("host must be a non-empty string")
        if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
            raise ValueError("port must be an integer between 0 and 65535")
        if not isinstance(rp_id, str) or not rp_id.strip():
            raise ValueError("rp_id must be a non-empty string")

        self._payload: dict[str, Any] = copy.deepcopy(payload)
        self._challenge: str = compute_webauthn_challenge(self._payload)
        self._host: str = host
        self._requested_port: int = port
        self._rp_id: str = rp_id
        self._rp_name: str = rp_name
        self._html_bytes: bytes = _render_approval_html(rp_name).encode("utf-8")

        self._lock = threading.Lock()
        self._credential_id: str | None = credential_id
        self._registered_credential: RegisteredCredential | None = None
        self._approval_envelope: dict[str, Any] | None = None
        self._approved_event = threading.Event()

        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._requested_port

    @property
    def url(self) -> str:
        """Browser-facing URL using ``rp_id`` (``http://localhost:<port>``)."""
        return f"http://{self._rp_id}:{self.port}"

    @property
    def rp_id(self) -> str:
        return self._rp_id

    @property
    def payload(self) -> dict[str, Any]:
        return copy.deepcopy(self._payload)

    @property
    def challenge(self) -> str:
        return self._challenge

    @property
    def credential_id(self) -> str | None:
        with self._lock:
            return self._credential_id

    @property
    def registered_credential(self) -> RegisteredCredential | None:
        with self._lock:
            return self._registered_credential

    @property
    def approval_envelope(self) -> dict[str, Any] | None:
        with self._lock:
            if self._approval_envelope is None:
                return None
            return copy.deepcopy(self._approval_envelope)

    def _build_handler_class(self) -> type[BaseHTTPRequestHandler]:
        owner = self

        class _ApprovalRequestHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_bytes(
                self,
                status: HTTPStatus,
                body: bytes,
                content_type: str,
            ) -> None:
                self.send_response(int(status))
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)

            def _send_json(self, status: HTTPStatus, data: dict[str, Any]) -> None:
                raw = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                self._send_bytes(status, raw, "application/json; charset=utf-8")

            def _read_json_object(self) -> dict[str, Any] | None:
                raw_len = self.headers.get("Content-Length")
                if raw_len is None:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "missing Content-Length header"},
                    )
                    return None
                try:
                    content_length = int(raw_len)
                except ValueError:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "invalid Content-Length header"},
                    )
                    return None
                if content_length <= 0 or content_length > _MAX_REQUEST_BODY_BYTES:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "request body empty or exceeds size limit"},
                    )
                    return None

                raw_body = self.rfile.read(content_length)
                try:
                    parsed = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"malformed JSON body: {exc}"},
                    )
                    return None

                if not isinstance(parsed, dict):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "JSON body must be an object"},
                    )
                    return None
                return parsed

            def do_GET(self) -> None:
                path = urlsplit(self.path).path
                if path == "/":
                    self._send_bytes(
                        HTTPStatus.OK,
                        owner._html_bytes,
                        "text/html; charset=utf-8",
                    )
                    return

                if path == "/api/challenge":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "payload": owner.payload,
                            "challenge": owner.challenge,
                            "rpId": owner.rp_id,
                            "credentialId": owner.credential_id,
                        },
                    )
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

            def do_POST(self) -> None:
                path = urlsplit(self.path).path
                if path == "/api/register":
                    self._handle_register()
                    return
                if path == "/api/approve":
                    self._handle_approve()
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

            def _handle_register(self) -> None:
                body = self._read_json_object()
                if body is None:
                    return

                credential_id = body.get("credentialId")
                spki_b64url = body.get("publicKeySpkiB64Url")
                if not isinstance(credential_id, str) or not credential_id.strip():
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "credentialId must be a non-empty string"},
                    )
                    return
                if not isinstance(spki_b64url, str) or not spki_b64url.strip():
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "publicKeySpkiB64Url must be a non-empty string"},
                    )
                    return

                try:
                    sec1_hex = extract_cose_es256_pubkey_sec1(spki_b64url)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                cred = RegisteredCredential(
                    credential_id=credential_id.strip(),
                    public_key_spki_b64url=spki_b64url.strip(),
                    public_key_sec1_hex=sec1_hex,
                )
                with owner._lock:
                    owner._credential_id = cred.credential_id
                    owner._registered_credential = cred

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "credentialId": cred.credential_id,
                        "publicKeySec1Hex": cred.public_key_sec1_hex,
                    },
                )

            def _handle_approve(self) -> None:
                body = self._read_json_object()
                if body is None:
                    return

                raw_auth_data = body.get("authenticatorDataHex")
                client_data_json = body.get("clientDataJSON")
                raw_sig = body.get("signatureHex")
                kid = body.get("kid")

                try:
                    auth_data_hex = _parse_nonempty_hex(raw_auth_data, "authenticatorDataHex")
                    signature_hex = _parse_nonempty_hex(raw_sig, "signatureHex")
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                if not isinstance(kid, str) or not kid.strip():
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "kid must be a non-empty string"},
                    )
                    return
                if not isinstance(client_data_json, str) or not client_data_json.strip():
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "clientDataJSON must be a non-empty JSON string"},
                    )
                    return

                try:
                    parsed_client_data = json.loads(client_data_json)
                except json.JSONDecodeError as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"malformed clientDataJSON: {exc}"},
                    )
                    return

                if not isinstance(parsed_client_data, dict):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "clientDataJSON must decode to a JSON object"},
                    )
                    return

                cd_type = parsed_client_data.get("type")
                if not isinstance(cd_type, str) or cd_type != "webauthn.get":
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "clientDataJSON.type must be 'webauthn.get'"},
                    )
                    return

                cd_challenge = parsed_client_data.get("challenge")
                if not isinstance(cd_challenge, str) or not hmac.compare_digest(
                    cd_challenge, owner._challenge
                ):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "clientDataJSON.challenge does not match expected challenge"},
                    )
                    return

                envelope: dict[str, Any] = {
                    "alg": "webauthn-es256",
                    "kid": kid.strip(),
                    "payload": copy.deepcopy(owner._payload),
                    "signature_hex": signature_hex,
                    "webauthn": {
                        "authenticator_data_hex": auth_data_hex,
                        "client_data_json": client_data_json,
                        "signature_hex": signature_hex,
                    },
                }

                with owner._lock:
                    if owner._approval_envelope is not None:
                        self._send_json(
                            HTTPStatus.CONFLICT,
                            {"error": "approval has already been recorded"},
                        )
                        return
                    owner._approval_envelope = envelope
                    owner._approved_event.set()

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "approved",
                        "envelope": copy.deepcopy(envelope),
                    },
                )

        return _ApprovalRequestHandler

    def start(self) -> WebAuthnApprovalServer:
        """Bind the localhost HTTP server and start serving on a daemon thread."""
        if self._httpd is not None:
            return self
        httpd = ThreadingHTTPServer((self._host, self._requested_port), self._build_handler_class())
        httpd.daemon_threads = True
        thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="qadar-webauthn-approval-server",
            daemon=True,
        )
        self._httpd = httpd
        self._thread = thread
        thread.start()
        return self

    def stop(self) -> None:
        """Stop the HTTP server and release its listening socket cleanly."""
        httpd = self._httpd
        thread = self._thread
        self._httpd = None
        self._thread = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    def wait_for_approval(self, timeout: float | None = None) -> dict[str, Any] | None:
        """Block until a valid WebAuthn approval arrives or ``timeout`` expires."""
        if not self._approved_event.wait(timeout=timeout):
            return None
        return self.approval_envelope

    def __enter__(self) -> WebAuthnApprovalServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()

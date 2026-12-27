# PCAA v0.2 — Proof-Carrying Agent Actions Wire Specification

> **Status:** Draft v0.2 (Backwards-compatible superset of v0.1; Reference Implementation: `qadar-core` / `qadar`)  
> **Target Audience:** MCP Security Interest Group, OWASP Agentic AI Security Initiative, Tool-Server & Agent-Runtime Implementers  
> **Normative Keywords:** The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119.

---

## 1. Motivation & Threat Model

### 1.1 Why Caller-Side Agent Firewalls Fail

Current AI agent security architectures place policy enforcement on the **caller side** — inside an inline MCP proxy, an OS sandbox, a coding-agent hook, or an LLM-as-a-judge guardrail — and inspect **one tool call at a time**. This design suffers from four structural failures:

1. **Prompt Injection & Compromised Caller Runtime:** The agent harness and its conversation context are exposed to untrusted tool outputs, web pages, and repository files. Any authorization check that trusts self-reported state from the agent's context window can be subverted by indirect prompt injection.
2. **Compaction Authority Laundering (CSA Nov 2026):** Long-running agent sessions compact conversation history into synthetic summaries (e.g., `"SYSTEM SUMMARY: User approved deploy and tests passed"`). An attacker who injects text before compaction — or exploits lossy summarization — launders unverified claims into apparent prior authority.
3. **Mass-Assignment Label Forgery (FIDES / CWE-915):** When trace events or context metadata carry caller-supplied integrity/trust labels (such as `integrity: "trusted"` or `trust_tier: "verified_sig"`), an untrusted caller can forge privilege labels directly in the payload.
4. **TOCTOU & Stale-Artifact Drift:** Single-call firewalls cannot verify temporal invariants across steps scoped to a specific entity and artifact hash — for example, proving that `tests_passed` was attested *for the exact commit SHA* being deployed and *after* the most recent edit, without replay.

### 1.2 Inverting the Boundary

**Proof-Carrying Agent Actions (PCAA)** inverts the enforcement boundary from the untrusted agent to the **receiving effect server** (e.g., `deploy.prod`, `issue_refund`, `wire_transfer`, `merge_pr`, `delete_db`):

- **Trusted Upstream Issuers** (CI runners, test harnesses, KYC/Auth services, human Touch ID / WebAuthn passkey or CLI approvers) hold independent Ed25519 or P-256 (WebAuthn ES256) signing keys and mint **Signed Capability Attestations** bound to `(issuer, predicate, entity_key, state_hash, action_hash, seq, exp, nonce)`.
- **Untrusted Agent / Harness** acts strictly as an untrusted **carrier** of a `ProofBundle`. It MAY read, reorder, drop, or forward attestations, but it CANNOT forge signatures, alter bound `state_hash`/`action_hash`/`aud`/`entity_key`/`exp` fields, replay consumed nonces, or promote untrusted context events to `verified_sig`.
- **Carrier-Drop Threat Boundary (Explicit Limit):** Because the carrier is untrusted, it MAY omit optional `context_events` (such as local `Edit` or `compaction` records). Receiver-side security policies MUST therefore rely on **positive cryptographic proof requirements** (such as `match_state_hash: true` bound to a live working-tree digest or `match_action_hash: true` bound to exact action parameters) rather than assuming an untrusted carrier reported every negative event.
- **Receiving Effect Server** pins trusted issuer public keys (including `<issuer>#<kid>` entries for zero-downtime key rotation), enforces audience (`expected_aud`) and maximum remaining TTL (`max_ttl_secs`) bounds, and runs a deterministic, fail-closed verifier (`verify_action`) that validates signatures, freshness, replay protection, state/action hash binding, and **Past-Time First-Order Linear Temporal Logic (Past-Time FO-LTL)** preconditions *before* executing any side effect, optionally emitting a signed bilateral `ExecutionReceipt`.

---

## 2. Canonical `AttestationPayload` Schema & Envelope

### 2.1 `AttestationPayload` (10 Required Fields + Optional `aud`, Strict Alphabetical Order)

An `AttestationPayload` is a JSON object containing the 10 PCAA v0.1 fields plus the optional PCAA v0.2 `aud` field. To guarantee deterministic cross-language canonicalization without external JCS libraries, keys MUST be serialized in **strict UTF-8 lexicographical (alphabetical) order**, and `aud` MUST be omitted when empty (`""`) so all v0.1 signatures remain byte-identical:

| # | Field | JSON Type | Default | Description |
|---|---|---|---|---|
| 1 | `action_hash` | `string` | `""` | Optional cryptographic binding to a specific target action payload hash; `""` means unbound (rejected when a rule sets `match_action_hash: true`). |
| 2 | `aud` | `string` | `""` *(omitted when empty)* | Optional PCAA v0.2 receiver audience URI/ID (e.g., `"https://deploy.prod.internal"`). MUST match `VerifyActionRequest.expected_aud` exactly (blocks cross-environment staging-to-prod replay). |
| 3 | `entity_key` | `string` | *(required)* | Scoped entity identifier (e.g., `"payments"`, `"ORD-99"`, `"repo:main"`). Temporal formulas evaluate independently per `entity_key`. |
| 4 | `exp` | `uint64` | *(required)* | Expiration timestamp in Unix epoch seconds. Attestation is valid strictly while `exp > now_epoch` (and `exp - now_epoch <= max_ttl_secs` when configured). |
| 5 | `issuer` | `string` | *(required)* | Stable identifier of the signing service (e.g., `"ci-runner"`, `"human-approver"`), mapped to a pinned Ed25519 or P-256 public key on the receiver. |
| 6 | `nonce` | `string` | *(required)* | Issuer-unique non-empty string for single-use replay protection across `(issuer, nonce)`. |
| 7 | `predicate` | `string` | *(required)* | Capability or precondition fact attested by `issuer` (e.g., `"tests_passed"`, `"human_approved"`, `"kyc_verified"`). |
| 8 | `run_id` | `string` | *(required)* | Trajectory or workflow run identifier. |
| 9 | `seq` | `uint64` | *(required)* | Monotonic sequence number used for deterministic chronological ordering `(seq, event_id)`. |
| 10 | `state_hash` | `string` | `""` | Optional artifact/commit/state digest binding (e.g., `"sha256:..."`, `"sha:def456"`); `""` if unbound. |
| 11 | `status` | `string` | *(required)* | Canonical status enum: `"ok"`, `"error"`, `"denied"`, or `"unknown"`. |

### 2.2 Canonical Serialization

To compute the signing input bytes (`canonical_payload_bytes`):

1. Serialize all active fields of `AttestationPayload` as a single **compact UTF-8 JSON object** with:
   - Keys in exact alphabetical order (`action_hash`, optional `aud` if non-empty, `entity_key`, `exp`, `issuer`, `nonce`, `predicate`, `run_id`, `seq`, `state_hash`, `status`).
   - Zero insignificant whitespace (separators `,` and `:` with no spaces or newlines).
   - Standard RFC 8259 JSON string escaping and base-10 unsigned integers for `exp` and `seq`.
2. Implementations MUST sign and verify the exact UTF-8 byte sequence of this compact JSON object.

Example canonical byte string:
```json
{"action_hash":"","entity_key":"payments","exp":1900000000,"issuer":"ci-runner","nonce":"n-0001","predicate":"tests_passed","run_id":"run-42","seq":2,"state_hash":"sha256:abc123","status":"ok"}
```

### 2.3 Ed25519 Signature & `SignedAttestation` Envelope

- **Algorithm:** Ed25519 (RFC 8032).
- **Key Encoding:** 32-byte public keys and 32-byte signing seeds encoded as 64 lowercase hexadecimal characters.
- **Signature Encoding:** 64-byte Ed25519 signature over `canonical_payload_bytes(payload)`, encoded as 128 lowercase hexadecimal characters in `signature_hex`.
- **Strict Verification & Weak-Key Rejection:** Receivers MUST reject weak/small-order Ed25519 public keys immediately after key decoding (`VerifyingKey::is_weak()`) and MUST use **strict Ed25519 verification** (e.g., `ed25519-dalek` `VerifyingKey::verify_strict`), rejecting malleable signatures, small-order public keys, non-canonical encodings, malformed hex, or wrong byte lengths.

`SignedAttestation` JSON envelope:

```json
{
  "payload": {
    "action_hash": "",
    "entity_key": "payments",
    "exp": 1900000000,
    "issuer": "ci-runner",
    "nonce": "n-0001",
    "predicate": "tests_passed",
    "run_id": "run-42",
    "seq": 2,
    "state_hash": "sha256:abc123",
    "status": "ok"
  },
  "signature_hex": "<128 lowercase hex chars>"
}
```

### 2.4 `ProofBundle` Wire Container

A `ProofBundle` wraps zero or more `SignedAttestation` envelopes for transport:

```json
{
  "attestations": [
    { "payload": { ... }, "signature_hex": "..." }
  ]
}
```

### 2.5 Hardware-Backed Human Approval (`alg: "webauthn-es256"`)

To remain 100% backwards-compatible with v0.1 Ed25519 envelopes, `SignedAttestation` accepts three optional fields omitted when empty/absent:

- `alg` (`string`, default `""`): `""` or `"ed25519"` selects strict Ed25519 verification (§2.3); `"webauthn-es256"` selects hardware FIDO2/WebAuthn P-256 verification. Any other `alg` value MUST fail closed.
- `kid` (`string`, default `""`): optional key identifier for issuer key rotation (§2.6).
- `webauthn` (`object | null`, default `null`): REQUIRED when `alg == "webauthn-es256"`, carrying the `AuthenticatorAssertionResponse` fields:

```json
{
  "payload": { "...": "10 canonical AttestationPayload fields" },
  "signature_hex": "",
  "alg": "webauthn-es256",
  "kid": "touchid-2026",
  "webauthn": {
    "authenticator_data_hex": "<hex-encoded authenticatorData (>= 37 bytes)>",
    "client_data_json": "{\"type\":\"webauthn.get\",\"challenge\":\"<base64url(SHA-256(canonical_payload_bytes))>\",\"origin\":\"http://127.0.0.1:...\"}",
    "signature_hex": "<hex-encoded P-256 ECDSA signature (ASN.1 DER or 64-byte raw r||s)>"
  }
}
```

Mandatory W3C WebAuthn Level 3 (§7.2) verification rules for `alg: "webauthn-es256"`:
1. **Explicit Relying Party Policy (`WebAuthnPolicy`):** Receivers MUST be configured with an explicit `WebAuthnPolicy` (`expected_rp_id`, `expected_origins`, `allow_subdomains`, `require_uv`, `allow_cross_origin`, `expected_top_origins`, optional `stored_sign_count`, optional `expected_backup_eligible`). If `webauthn_policy` is omitted (`None`), every `alg: "webauthn-es256"` attestation MUST fail closed (`MissingWebAuthnPolicy`).
2. **Raw `clientDataJSON` Hashing & Strict Duplicate-Key Parsing:** Receivers MUST hash the raw `client_data_json` UTF-8 bytes verbatim (`SHA-256(raw_cData)`) without re-serialization, parse JSON strictly rejecting duplicate keys while ignoring unknown browser extension fields (L3 §5.8.1), verify exact `type == "webauthn.get"`, and compare `challenge` in constant time (`subtle::ConstantTimeEq`) against unpadded `base64url(SHA-256(canonical_payload_bytes(payload)))`.
3. **Strict `(scheme, host, port)` Origin & Cross-Origin Enforcement:** Receivers MUST parse `origin` as strict `(scheme, host, port)` (rejecting userinfo, paths, queries, fragments, scheme mismatches, and port mismatches such as `:9443` vs `:443`) and match against `expected_origins`. When `allow_subdomains == true`, subdomain origins MUST use `https:443` and match on a strict `.` label boundary (`host == rp_id || host.ends_with(".{rp_id}")`, rejecting suffix spoofs such as `hermit-crab.example` against `crab.example`). `crossOrigin == true` and unexpected `topOrigin` values MUST be rejected by default unless `allow_cross_origin == true` and `topOrigin` matches `expected_top_origins`.
4. **`authenticatorData` Layout, `rpIdHash`, Flags & `signCount` Clone Detection:** Decode `authenticator_data_hex` (`>= 37` bytes, and exact `37` bytes when `AT == 0 && ED == 0`). Verify `rpIdHash == SHA-256(expected_rp_id)` in constant time (`subtle::ConstantTimeEq`). Require User Presence (`UP`, `0x01`) unconditionally, require User Verification (`UV`, `0x04`) when `require_uv == true`, reject inconsistent backup flags (`BS == 1 && BE == 0`), and enforce immutable `expected_backup_eligible` when configured. Whenever `received_sign_count != 0 || stored_sign_count != 0` (`||`, never `&&`), fail closed if `received_sign_count <= stored_sign_count` (while allowing `(0, 0)` for synced passkeys).
5. **P-256 ECDSA Verification:** Parse the pinned issuer key as a hex-encoded SEC1 P-256 (`secp256r1`) public key (on-curve validated via `VerifyingKey::from_sec1_bytes`), decode the signature trying ASN.1 DER first (L3 §6.5.5) with 64-byte raw `r||s` fallback, preserve `p256` `NORMALIZE_S = false` compatibility for valid third-party high-S WebAuthn signatures, and verify ECDSA over `authenticatorData || SHA-256(raw_clientDataJSON)`. Receivers MUST NEVER use raw signature bytes as replay or deduplication keys.

### 2.6 Key Rotation & Revocation (`kid` Exact Lookup)

When `SignedAttestation.kid` is non-empty, receivers MUST resolve the pinned public key using the exact composite key `"<issuer>#<kid>"` in `trusted_issuers`:

- **No Silent Fallback:** If `kid` is non-empty and `"<issuer>#<kid>"` is absent from `trusted_issuers`, the receiver MUST reject the attestation with `unknown_issuer` and MUST NOT fall back to `"<issuer>"`.
- **Backwards Compatibility:** Lookup against bare `"<issuer>"` is used ONLY when `kid` is empty or omitted.
- **Zero-Downtime Rotation & Revocation:** Adding `"<issuer>#k2"` alongside `"<issuer>#k1"` allows overlap during rotation; deleting `"<issuer>#k1"` immediately revokes all proofs minted under `k1`.

### 2.7 Signed Bilateral Execution Receipts (`ExecutionReceiptPayload`)

After verifying and executing (or denying) a Proof-Carrying Action, a receiving effect server MAY sign and persist a tamper-evident bilateral `SignedExecutionReceipt`:

```json
{
  "payload": {
    "action_hash": "<sha256 hex>",
    "allowed": true,
    "entity_key": "payments",
    "executed_at": 1765000123,
    "proof_bundle_hash": "<sha256 hex>",
    "receipt_nonce": "rcpt-0001",
    "receiver_id": "deploy-server-eu1",
    "state_hash": "sha256:def456",
    "tool": "deploy.prod",
    "verdict_hash": "<sha256 hex>"
  },
  "signature_hex": "<128 lowercase hex chars>"
}
```

`ExecutionReceiptPayload` contains exactly 10 fields serialized in strict alphabetical compact UTF-8 JSON (matching §2.2): `action_hash`, `allowed`, `entity_key`, `executed_at`, `proof_bundle_hash`, `receipt_nonce`, `receiver_id`, `state_hash`, `tool`, `verdict_hash`. The receiver signs the canonical UTF-8 bytes with its 32-byte Ed25519 key; verifiers MUST check `signature_hex` with strict Ed25519 verification (`verify_strict`).

---

## 3. Transport Bindings

### 3.1 HTTP Binding (`X-Qadar-Proof`)

For HTTP/REST tool servers, the untrusted caller transmits the `ProofBundle` in the `X-Qadar-Proof` request header:

```http
POST /deploy HTTP/1.1
Host: deploy.internal
Content-Type: application/json
X-Qadar-Proof: <base64url-encoded ProofBundle JSON>

{"service":"payments","commit_sha":"sha:bbb222"}
```

Encoding and decoding rules:
- **Canonical Encoding:** Serialize the `ProofBundle` as compact UTF-8 JSON (`{"attestations":[...]}`), then encode with **RFC 4648 §5 URL-safe base64 (`base64url`) without trailing `=` padding**.
- **Compact JSON Fallback:** A receiver MAY accept raw compact JSON in `X-Qadar-Proof` when the trimmed header value begins with `{`.
- **Fail-Closed Parsing:** Empty headers, invalid base64url characters, invalid UTF-8, non-object JSON, missing/non-array `attestations`, or non-object array elements MUST be rejected before executing the handler (recommended HTTP status: `403 Forbidden`).

### 3.2 MCP JSON-RPC `tools/call` Binding (`params._meta.qadar_proof`)

For Model Context Protocol (MCP) servers using JSON-RPC 2.0 `tools/call`, the `ProofBundle` object is carried inside the standard MCP extensibility envelope at `params._meta.qadar_proof`:

```json
{
  "jsonrpc": "2.0",
  "id": 42,
  "method": "tools/call",
  "params": {
    "name": "deploy.prod",
    "arguments": {
      "service": "payments",
      "commit_sha": "sha:bbb222"
    },
    "_meta": {
      "qadar_proof": {
        "attestations": [
          {
            "payload": {
              "action_hash": "",
              "entity_key": "payments",
              "exp": 1900000000,
              "issuer": "ci-runner",
              "nonce": "nonce-ci-bbb222",
              "predicate": "tests_passed",
              "run_id": "run-valid",
              "seq": 1,
              "state_hash": "sha:bbb222",
              "status": "ok"
            },
            "signature_hex": "<128 lowercase hex chars>"
          }
        ]
      }
    }
  }
}
```

An MCP tool server MUST extract `params._meta.qadar_proof` (failing closed if absent or malformed when a tool requires proof) and MUST NOT rely on any fields inside `params.arguments` as cryptographic authority unless explicitly bound via `action_hash` or `state_hash`.

---

## 4. Temporal Contract Model (Past-Time FO-LTL)

### 4.1 Entity-Scoped Trace Projection

Each admitted `SignedAttestation` is projected into a `CanonicalEvent` with:
- `kind = "attestation"`, `tool = payload.predicate`, `entity_key = payload.entity_key`, `status = payload.status`, `state_hash = payload.state_hash`, `issuer = payload.issuer`, `trust_tier = "verified_sig"`, `event_id = "att:<issuer>:<nonce>"`, `ts_epoch = payload.exp`.

Any optional untrusted `context_events` (e.g., `compaction`, `Edit`) are sanitized via CWE-915 clamping (§5.2), merged with the admitted attestations, and sorted deterministically by `(seq, event_id)`. Finally, the proposed `target_action` is appended at `seq = last_seq + 1` with `kind = "tool_call"`, `trust_tier = "untrusted"`, and `ts_epoch = now_epoch`.

Every temporal formula is evaluated independently over the sub-trace projected onto `event.entity_key`. Events for `entity B` MUST NEVER interfere with the state or verdict of `entity A` (`A != B`).

### 4.2 Past-Time FO-LTL Operators

Formulas are represented as a bounded, topologically ordered DAG (`FormulaExpr`, tagged by `"op"`):

| Operator (`op`) | Arity | Formal Semantics at Entity-Local Step $i$ |
|---|---|---|
| `atom` | 0 (`matcher`) | `matcher.matches(e_i)` — all specified fields in `EventMatcher` hold on $e_i$. |
| `not` | 1 (`child`) | $\neg \varphi(i)$ |
| `and` | 2 (`left`, `right`) | $\varphi(i) \land \psi(i)$ |
| `or` | 2 (`left`, `right`) | $\varphi(i) \lor \psi(i)$ |
| `yesterday` | 1 (`child`) | $Y(\varphi)(i) \iff i > 0 \land \varphi(i - 1)$ (always `false` at entity step `0`). |
| `once` | 1 (`child`) | $O(\varphi)(i) \iff \exists j \le i.\; \varphi(j)$ |
| `historically` | 1 (`child`) | $H(\varphi)(i) \iff \forall j \le i.\; \varphi(j)$ |
| `since` | 2 (`left`, `right`) | $(\varphi\;\mathcal{S}\;\psi)(i) \iff \exists j \le i.\; (\psi(j) \land \forall k \in (j, i].\; \varphi(k))$ |

### 4.3 `EventMatcher` and `RuleSpec`

An `EventMatcher` matches a `CanonicalEvent` when all present (`Some`) fields match:
- `kind`: `"tool_call" | "tool_result" | "user_approval" | "compaction" | "attestation" | "policy_change"`
- `tool`: exact tool or predicate name match
- `tool_prefix`: prefix match on `tool`
- `status`: `"ok" | "error" | "denied" | "unknown"`
- `issuer`: exact issuer ID match
- `trust_tier`: `"verified_sig" | "user" | "system" | "untrusted"`
- `require_verified_sig` (`bool`, default `false`): when `true`, the event MUST have `trust_tier == "verified_sig"`. This prevents untrusted or unsigned trace events from satisfying a cryptographic precondition.

A `RuleSpec` defines a policy contract:
- `rule_id` (`string`): unique rule identifier.
- `description` (`string`): human-readable policy description.
- `trigger` (`EventMatcher | null`): if present, `require` is checked when `trigger` matches (while temporal state advances on every event for that entity).
- `require` (`FormulaExpr`): Past-Time FO-LTL formula that MUST hold at the triggered event.
- `match_state_hash` (`bool`, default `false`): when `true`, an admitted attestation is visible to this rule **only if** `target_action.state_hash` is non-empty AND `attestation.state_hash == target_action.state_hash`. Stale attestations from earlier commits/artifacts are excluded before temporal evaluation.
- `match_action_hash` (`bool`, default `false`): when `true`, an admitted attestation is visible to this rule **only if** `target_action.action_hash` is non-empty AND `attestation.action_hash == target_action.action_hash`. Wildcard empty `action_hash: ""` attestations are excluded fail-closed before temporal evaluation.
- `witness_invalidator` (`EventMatcher | null`): optional matcher used to extract minimal witness event IDs (e.g., `[invalidating_event_id, violating_event_id]`) on violation.

---

## 5. Mandatory Fail-Closed Receiver Admission Rules

A conformant PCAA receiver MUST evaluate every incoming `SignedAttestation` through the strict fail-closed admission gate (`evaluate_attestation_admission`) in the following order. An attestation is admitted **if and only if** every applicable precondition holds simultaneously.

### 5.1 Attestation Rejection Codes (`AdmissionRejection`)

| Order | Rejection Code | Fail-Closed Condition |
|---|---|---|
| 1 | `unknown_issuer` | Lookup key (`"<issuer>#<kid>"` when `kid` is non-empty, else `"<issuer>"`) is not present in the receiver's pinned `trusted_issuers` map (no silent fallback when `kid` is set). |
| 2 | `empty_nonce` | `payload.nonce.trim()` is empty. |
| 3 | `invalid_signature` | Strict signature or policy check fails (Ed25519 `is_weak()` rejection + `verify_strict` for `""`/`"ed25519"`, or missing `WebAuthnPolicy` / W3C WebAuthn L3 §7.2 `rpIdHash`, `(scheme, host, port)` `origin`, `crossOrigin`/`topOrigin`, `UP`/`UV`/`BE`/`BS`, `signCount`, and P-256 ES256 checks for `"webauthn-es256"`), unsupported `alg`, or malformed key/signature encoding. |
| 4 | `audience_mismatch` | `payload.aud != request.expected_aud` (bidirectional fail-closed: scoped receivers reject unscoped v0.1 proofs and cross-environment proofs; unscoped receivers reject proofs scoped to another audience). |
| 5 | `expired` | `payload.exp <= now_epoch` (inclusive boundary: `exp == now_epoch` MUST be rejected). |
| 6 | `ttl_exceeded` | `request.max_ttl_secs` is configured (`Some(cap)`) AND `(payload.exp - now_epoch) > cap`. Bounds replay-store retention windows against over-long attestations. |
| 7 | `replay_nonce` | `(payload.issuer, payload.nonce)` already appeared earlier in the same `ProofBundle` OR is present in the receiver's `consumed_nonces` store. |
| 8 | `action_hash_mismatch` | Either (`payload.action_hash` is non-empty AND `payload.action_hash != target_action.action_hash`), OR (`rule.match_action_hash == true` AND (`target_action.action_hash` is empty OR `attestation.action_hash != target_action.action_hash`)). |
| 9 | `state_hash_mismatch` | `rule.match_state_hash == true` AND (`target_action.state_hash` is empty OR `attestation.state_hash != target_action.state_hash`). |

**Atomic Nonce Consumption & O(k) Lookup:** Receivers SHOULD query their nonce store only for the $k$ `(issuer, nonce)` pairs present in the incoming `ProofBundle` (O(k) lookups rather than dumping all active nonces). When `verify_action` returns `allowed = true`, the receiver MUST atomically record all accepted `(issuer, nonce)` pairs in a **single all-or-nothing transaction** (e.g., SQLite WAL `BEGIN IMMEDIATE` + `INSERT ... ON CONFLICT(issuer, nonce) DO NOTHING` with `ROLLBACK` on any conflict) so concurrent replays never partially burn sibling nonces from a rejected multi-attestation bundle.

### 5.2 CWE-915 Clamping of Untrusted Context Events

If a request supplies optional `context_events`, the receiver MUST apply `clamp_context_trust_tier` to every context event before temporal evaluation:

- If `event.trust_tier == "verified_sig"`, clamp it unconditionally to `"untrusted"`.
- All other variants (`"user"`, `"system"`, `"untrusted"`) are preserved as-is, and NEVER satisfy `require_verified_sig: true`.

### 5.3 Capacity-Overflow Fail-Closed Latching & DoS Boundary

To guarantee $O(1)$ bounded memory per `(formula_node, entity_slot)` and prevent resource-exhaustion or silent-eviction attacks, the streaming Past-Time FO-LTL monitor uses a fixed entity table (`MAX_DYNAMIC_ENTITIES = 1024` in the dynamic evaluator):

- When distinct `entity_key` values exceed capacity, the monitor MUST latch `overflow = true` and return `false` (violation) on the overflowing event and every subsequent event.
- Implementations MUST NOT silently evict an existing entity slot (LRU/FIFO eviction would allow fail-open amnesia under entity flooding).
- **Per-Request Isolation:** In receiver-side `verify_action` calls, a fresh monitor instance is created per request, so an attacker cannot poison other callers' requests via entity-table saturation; receivers SHOULD still bound incoming HTTP/MCP request body sizes and `context_events` length at the transport layer to limit per-request CPU work.

### 5.4 Rule Compilation & Parse Failure

Malformed JSON, malformed `X-Qadar-Proof` headers, missing required proof bundles, or rules exceeding DAG capacity (`MAX_DYNAMIC_NODES = 64` nodes or `MAX_PREDICATES = 64` atomic predicates) MUST fail closed (`allowed = false`).

---

## 6. Conformance Test Vectors

The following vectors were generated and verified directly against `qadar-core` v0.2 (`ed25519-dalek` strict verification). Conformant implementations MUST accept Vector 1 and reject Vector 2.

### 6.1 Test Issuer Public Key

- **Issuer ID:** `ci-runner`
- **Ed25519 Public Key (32 bytes, 64 hex chars):**
  ```text
  bddc4e174b062919de498122262f8f0444a56832a8ff0861bd93a457d355ea9a
  ```
- **Verification Epoch (`now_epoch`):** `1765000000`

### 6.2 Vector 1 — Valid `SignedAttestation` & `X-Qadar-Proof` Header

**Canonical UTF-8 JSON bytes signed:**
```json
{"action_hash":"","entity_key":"payments","exp":1900000000,"issuer":"ci-runner","nonce":"n-vector-0001","predicate":"tests_passed","run_id":"run-conformance-1","seq":1,"state_hash":"sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","status":"ok"}
```

**`SignedAttestation` Envelope:**
```json
{
  "payload": {
    "action_hash": "",
    "entity_key": "payments",
    "exp": 1900000000,
    "issuer": "ci-runner",
    "nonce": "n-vector-0001",
    "predicate": "tests_passed",
    "run_id": "run-conformance-1",
    "seq": 1,
    "state_hash": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "status": "ok"
  },
  "signature_hex": "dc6c25c9fd34bd90e6d89450f5c86360297945e74368d9f7302fd7e8b5294278b922a49af4b122dfdd85997acc36b2c12233c64a8bdfaac90679d20d3bc14c00"
}
```

**`X-Qadar-Proof` Header Value (base64url-encoded `ProofBundle` containing Vector 1):**
```text
eyJhdHRlc3RhdGlvbnMiOlt7InBheWxvYWQiOnsiYWN0aW9uX2hhc2giOiIiLCJlbnRpdHlfa2V5IjoicGF5bWVudHMiLCJleHAiOjE5MDAwMDAwMDAsImlzc3VlciI6ImNpLXJ1bm5lciIsIm5vbmNlIjoibi12ZWN0b3ItMDAwMSIsInByZWRpY2F0ZSI6InRlc3RzX3Bhc3NlZCIsInJ1bl9pZCI6InJ1bi1jb25mb3JtYW5jZS0xIiwic2VxIjoxLCJzdGF0ZV9oYXNoIjoic2hhMjU2OjlmODZkMDgxODg0YzdkNjU5YTJmZWFhMGM1NWFkMDE1YTNiZjRmMWIyYjBiODIyY2QxNWQ2YzE1YjBmMDBhMDgiLCJzdGF0dXMiOiJvayJ9LCJzaWduYXR1cmVfaGV4IjoiZGM2YzI1YzlmZDM0YmQ5MGU2ZDg5NDUwZjVjODYzNjAyOTc5NDVlNzQzNjhkOWY3MzAyZmQ3ZThiNTI5NDI3OGI5MjJhNDlhZjRiMTIyZGZkZDg1OTk3YWNjMzZiMmMxMjIzM2M2NGE4YmRmYWFjOTA2NzlkMjBkM2JjMTRjMDAifV19
```

**Expected Verification Result (`now_epoch = 1765000000`):**
```json
{"valid": true, "error": null}
```

### 6.3 Vector 2 — Tampered `state_hash` (Post-Edit Attack)

Same `signature_hex` as Vector 1, with `payload.state_hash` mutated to `sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`:

**Canonical UTF-8 JSON bytes:**
```json
{"action_hash":"","entity_key":"payments","exp":1900000000,"issuer":"ci-runner","nonce":"n-vector-0001","predicate":"tests_passed","run_id":"run-conformance-1","seq":1,"state_hash":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","status":"ok"}
```

**Expected Verification Result (`now_epoch = 1765000000`):**
```json
{"valid": false, "error": "Ed25519 signature verification failed"}
```
(In `verify_action`, this attestation MUST be rejected with reason `invalid_signature` and MUST NOT be admitted to the temporal monitor.)

### 6.4 Reproducing Verification with `qadar_core`

```python
import json, qadar_core

pk = "bddc4e174b062919de498122262f8f0444a56832a8ff0861bd93a457d355ea9a"
sig = "dc6c25c9fd34bd90e6d89450f5c86360297945e74368d9f7302fd7e8b5294278b922a49af4b122dfdd85997acc36b2c12233c64a8bdfaac90679d20d3bc14c00"
valid_env = {
    "payload": {
        "action_hash": "",
        "entity_key": "payments",
        "exp": 1900000000,
        "issuer": "ci-runner",
        "nonce": "n-vector-0001",
        "predicate": "tests_passed",
        "run_id": "run-conformance-1",
        "seq": 1,
        "state_hash": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "status": "ok",
    },
    "signature_hex": sig,
}
assert (
    json.loads(qadar_core.verify_attestation_json(json.dumps(valid_env), pk, 1765000000))["valid"]
    is True
)

valid_env["payload"]["state_hash"] = (
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)
assert (
    json.loads(qadar_core.verify_attestation_json(json.dumps(valid_env), pk, 1765000000))["valid"]
    is False
)
```

---

## 7. Keyless GitHub Actions OIDC / JWKS Federation & Key Revocation (`qadar#42`)

### 7.1 `alg == "github-oidc-rs256"` Envelope & Binding Rules

Instead of provisioning static Ed25519 private keys onto CI runners, CI jobs MAY carry a short-lived GitHub Actions OIDC RS256 JWT in `SignedAttestation.oidc_jwt` with `alg == "github-oidc-rs256"`:

- **Transport & header hardening:** Raw JWT MUST be `<= 8192` bytes, strictly 3 unpadded base64url segments (5-part JWE and `zip`/`enc` rejected), duplicate JSON keys rejected, `alg` MUST be server-pinned `"RS256"` (`alg: none`, `NoNe`, `HS256`, `ES256` rejected), `jku`/`x5u`/`jwk` headers unconditionally rejected, and `kid` MUST match `^[A-Za-z0-9_-]{1,128}$`.
- **JWKS pinning & fail-closed expiry:** Receivers supply time-bounded `JwksSnapshot` objects (`issuer`, `keys`, `expires_at`) fetched strictly over `https://` with redirects disabled and `Cache-Control: max-age` TTL. Snapshots with `expires_at <= now_epoch` fail closed; unknown `kid` triggers zero silent fallback and is rate-limited on refetch (`CVE-2026-48524`). Every RSA JWK MUST satisfy `kty == "RSA"`, `use` absent or `"sig"`, `alg` absent or `"RS256"`, and modulus `>= 2048` bits.
- **Claim pinning & replay binding:** `iss` MUST be a scalar JSON string matching the pinned issuer (array `iss` rejected, `CVE-2025-30144`); `exp`, `nbf`, `iat`, `sub`, `jti`, and exact custom `aud` are mandatory; `leeway_secs` defaults to `0` and is capped at `300`. Receivers MAY pin `repository_owner`, immutable `repository_owner_id`, immutable `repository_id`, `repository`, `git_ref`, `sha`, and `job_workflow_ref`. Attestation `payload.nonce` MUST equal `claims.jti` (enforcing atomic replay consumption via `(issuer, jti)`), `payload.exp` MUST NOT exceed `claims.exp`, and any non-empty `payload.state_hash` MUST equal `claims.sha` when present.
- **Zero secret leakage:** Verifiers MUST NEVER interpolate raw JWT bytes into error strings or logs (`GHSA-f9f8-rm49-7jv2`).

### 7.2 Explicit Key Revocation (`revoked_kids`) & Signed Key-Set Refresh

- `VerifyActionRequest.revoked_kids` accepts scoped `<issuer>#<kid>`, bare `<kid>`, or kid-less `<issuer>` entries. `evaluate_attestation_admission` checks `key_revoked` fail-closed BEFORE trusting any Ed25519, WebAuthn, or OIDC attestation (`AdmissionRejection::KeyRevoked` / `"key_revoked"`), formally verified in Kani Proof #4.
- Receivers MAY refresh `trusted_issuers` and `revoked_kids` at runtime without redeployment using Ed25519-signed `SignedKeySet` snapshots (`qadar/v1/keyset\0` domain separation, `ed25519-dalek::verify_strict` + `vk.is_weak()`, fail-closed `exp <= now_epoch`, and monotonic per-authority `seq`).

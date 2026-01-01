/**
 * Zero-dependency Node.js/WASM Proof-Carrying Agent Action verifier backed by
 * qadar-core compiled to wasm32-unknown-unknown.
 */
import crypto from "node:crypto";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const qadarCore = require("../pkg/qadar_core.js");

const utf8StrictDecoder = new TextDecoder("utf-8", { fatal: true });
const BASE64URL_RE = /^[A-Za-z0-9_-]+={0,2}$/;
const MAX_U64 = (1n << 64n) - 1n;

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function canonicalizeValue(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("computeActionHash does not allow NaN or Infinity");
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeValue(item)).join(",")}]`;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const key of keys) {
      if (value[key] === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalizeValue(value[key])}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new TypeError(`Unsupported value type in computeActionHash: ${typeof value}`);
}

/**
 * Compute a deterministic `sha256:<64-hex>` digest over canonical sorted-key
 * compact JSON action parameters (byte-identical to Python `compute_action_hash`).
 *
 * @param {Record<string, unknown>} params
 * @returns {string}
 */
export function computeActionHash(params) {
  if (!isPlainObject(params)) {
    throw new TypeError("params must be a plain object");
  }
  const canonical = canonicalizeValue(params);
  const hex = crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
  return `sha256:${hex}`;
}

function toU64BigInt(value, fieldName) {
  if (typeof value === "bigint") {
    if (value < 0n || value > MAX_U64) {
      throw new RangeError(`${fieldName} must be an unsigned 64-bit integer`);
    }
    return value;
  }
  if (typeof value === "number" && Number.isInteger(value) && value >= 0 && Number.isSafeInteger(value)) {
    return BigInt(value);
  }
  throw new TypeError(`${fieldName} must be a non-negative integer`);
}

function parseProofBundleJson(rawJson) {
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(`Malformed ProofBundle JSON: ${err.message}`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error("Malformed ProofBundle JSON: expected a JSON object with an 'attestations' array");
  }
  if (!Array.isArray(parsed.attestations)) {
    throw new Error("Malformed ProofBundle JSON: 'attestations' must be an array");
  }
  for (let i = 0; i < parsed.attestations.length; i += 1) {
    if (!isPlainObject(parsed.attestations[i])) {
      throw new Error(`Malformed ProofBundle JSON: attestation at index ${i} must be an object`);
    }
  }
  return { attestations: parsed.attestations };
}

/**
 * Return the underlying qadar-core crate version string from WASM.
 * @returns {string}
 */
export function wasmVersion() {
  return qadarCore.wasm_version();
}

/**
 * Decode a ProofBundle from an `X-Qadar-Proof` header value per PCAA SPEC §3.1.
 *
 * Accepts unpadded (or properly padded) RFC 4648 §5 base64url-encoded UTF-8 JSON
 * or compact JSON directly when starting with `{`. Fails closed by throwing an
 * Error on any empty, non-string, corrupt base64url, invalid UTF-8, or malformed
 * ProofBundle structure.
 *
 * @param {string} headerVal
 * @returns {{ attestations: Array<Record<string, unknown>> }}
 */
export function parseProofHeader(headerVal) {
  if (typeof headerVal !== "string" || headerVal.trim().length === 0) {
    throw new Error("X-Qadar-Proof header must be a non-empty string");
  }

  const trimmed = headerVal.trim();
  if (trimmed.startsWith("{")) {
    return parseProofBundleJson(trimmed);
  }

  if (!BASE64URL_RE.test(trimmed)) {
    throw new Error("Malformed X-Qadar-Proof header: invalid base64url characters");
  }
  if (trimmed.includes("=") && trimmed.length % 4 !== 0) {
    throw new Error("Malformed X-Qadar-Proof header: invalid base64url padding length");
  }

  const unpadded = trimmed.replace(/=+$/, "");
  if (unpadded.length === 0 || unpadded.length % 4 === 1) {
    throw new Error("Malformed X-Qadar-Proof header: invalid base64url length");
  }

  const decodedBytes = Buffer.from(unpadded, "base64url");
  // Reject non-canonical trailing bits that Node's base64url decoder would silently mask.
  if (decodedBytes.toString("base64url") !== unpadded) {
    throw new Error("Malformed X-Qadar-Proof header: non-canonical base64url encoding");
  }

  let decodedStr;
  try {
    decodedStr = utf8StrictDecoder.decode(decodedBytes);
  } catch (err) {
    throw new Error(`Malformed X-Qadar-Proof header: invalid UTF-8 (${err.message})`);
  }

  return parseProofBundleJson(decodedStr);
}

function normalizePolicyRecord(policy) {
  const normalized = structuredClone(policy);
  if (Object.hasOwn(normalized, "expected_origin")) {
    const single = normalized.expected_origin;
    if (single !== undefined && single !== null) {
      if (typeof single !== "string" || single.length === 0) {
        throw new TypeError("invalid webauthn policy: expected_origin must be a non-empty string");
      }
      const merged = [single];
      if (normalized.expected_origins !== undefined) {
        if (!Array.isArray(normalized.expected_origins)) {
          throw new TypeError("invalid webauthn policy: expected_origins must be an array");
        }
        for (const item of normalized.expected_origins) {
          if (!merged.includes(item)) {
            merged.push(item);
          }
        }
      }
      normalized.expected_origins = merged;
    }
    delete normalized.expected_origin;
  }
  return normalized;
}

function normalizePolicyJson(policy) {
  if (typeof policy === "string") {
    return policy;
  }
  if (isPlainObject(policy)) {
    return JSON.stringify(normalizePolicyRecord(policy));
  }
  throw new TypeError("invalid webauthn policy: expected object or JSON string");
}

function normalizePolicyObject(policy) {
  if (policy === null || policy === undefined) {
    return null;
  }
  if (!isPlainObject(policy)) {
    throw new TypeError("webauthnPolicy must be a plain object or null");
  }
  return normalizePolicyRecord(policy);
}

/**
 * Verify a single SignedAttestation envelope (Ed25519 or WebAuthn P-256)
 * against a pinned hex public key and verification epoch using qadar-core WASM.
 *
 * Fail-closed: returns `{ valid: false, error: "..." }` on any invalid input,
 * weak Ed25519 key, missing WebAuthn policy, bad signature, or expired timestamp
 * (`exp <= nowEpoch`).
 *
 * @param {string | Record<string, unknown>} envelope
 * @param {string} pubkeyHex
 * @param {number | bigint} nowEpoch
 * @param {string | Record<string, unknown> | null | undefined} [webauthnPolicy]
 * @returns {{ valid: boolean, error: string | null }}
 */
export function verifyAttestation(envelope, pubkeyHex, nowEpoch, webauthnPolicy = undefined) {
  let envelopeJson;
  if (typeof envelope === "string") {
    envelopeJson = envelope;
  } else if (isPlainObject(envelope)) {
    envelopeJson = JSON.stringify(envelope);
  } else {
    return { valid: false, error: "invalid envelope: expected object or JSON string" };
  }

  if (typeof pubkeyHex !== "string") {
    return { valid: false, error: "invalid pubkeyHex: expected string" };
  }

  let epochBigInt;
  try {
    epochBigInt = toU64BigInt(nowEpoch, "nowEpoch");
  } catch (err) {
    return { valid: false, error: err.message };
  }

  let policyJson;
  if (webauthnPolicy !== undefined && webauthnPolicy !== null) {
    try {
      policyJson = normalizePolicyJson(webauthnPolicy);
    } catch (err) {
      return { valid: false, error: err.message };
    }
  }

  const raw = qadarCore.wasm_verify_attestation_json(
    envelopeJson,
    pubkeyHex,
    epochBigInt,
    policyJson,
  );
  return JSON.parse(raw);
}

/**
 * Verify a WebAuthn P-256 (ES256) assertion against a pinned SEC1 public key
 * and a W3C WebAuthn Level 3 (§7.2) policy using qadar-core WASM.
 *
 * Fail-closed: returns `{ valid: false, error: "..." }` on any invalid input,
 * policy violation, or bad P-256 signature.
 *
 * @param {string | Record<string, unknown>} assertion
 * @param {string} pubkeySec1Hex
 * @param {string} expectedChallengeB64url
 * @param {string | Record<string, unknown>} policy
 * @returns {{ valid: boolean, error: string | null }}
 */
export function verifyWebAuthn(assertion, pubkeySec1Hex, expectedChallengeB64url, policy) {
  let assertionJson;
  if (typeof assertion === "string") {
    assertionJson = assertion;
  } else if (isPlainObject(assertion)) {
    assertionJson = JSON.stringify(assertion);
  } else {
    return { valid: false, error: "invalid assertion: expected object or JSON string" };
  }

  if (typeof pubkeySec1Hex !== "string") {
    return { valid: false, error: "invalid pubkeySec1Hex: expected string" };
  }
  if (typeof expectedChallengeB64url !== "string") {
    return { valid: false, error: "invalid expectedChallengeB64url: expected string" };
  }

  let policyJson;
  try {
    policyJson = normalizePolicyJson(policy);
  } catch (err) {
    return { valid: false, error: err.message };
  }

  const raw = qadarCore.wasm_verify_webauthn_json(
    assertionJson,
    pubkeySec1Hex,
    expectedChallengeB64url,
    policyJson,
  );
  return JSON.parse(raw);
}

/**
 * Verify a signed bilateral execution receipt against the receiver's Ed25519
 * public key hex using qadar-core WASM.
 *
 * @param {string | Record<string, unknown>} receipt
 * @param {string} pubkeyHex
 * @returns {{ valid: boolean, error: string | null }}
 */
export function verifyReceipt(receipt, pubkeyHex) {
  let receiptJson;
  if (typeof receipt === "string") {
    receiptJson = receipt;
  } else if (isPlainObject(receipt)) {
    receiptJson = JSON.stringify(receipt);
  } else {
    return { valid: false, error: "invalid receipt: expected object or JSON string" };
  }
  if (typeof pubkeyHex !== "string") {
    return { valid: false, error: "invalid pubkeyHex: expected string" };
  }
  const raw = qadarCore.wasm_verify_receipt_json(receiptJson, pubkeyHex);
  return JSON.parse(raw);
}

/**
 * Evaluate Past-Time FO-LTL RuleSpecs over CanonicalEvents using qadar-core WASM.
 *
 * @param {Array<Record<string, unknown>> | string} events
 * @param {Array<Record<string, unknown>> | string} rules
 * @returns {{ passed: boolean, violations: Array<Record<string, unknown>>, event_count: number }}
 */
export function evaluateTrace(events, rules) {
  const eventsJson = typeof events === "string" ? events : JSON.stringify(events);
  const rulesJson = typeof rules === "string" ? rules : JSON.stringify(rules);
  const raw = qadarCore.wasm_evaluate_trace_json(eventsJson, rulesJson);
  return JSON.parse(raw);
}

/**
 * Verify a GitHub Actions OIDC RS256 JWT against a pinned JWKS snapshot and
 * GithubOidcPolicy in WebAssembly.
 *
 * @param {string} rawJwt
 * @param {string | Record<string, unknown>} jwksSnapshot
 * @param {string | Record<string, unknown>} oidcPolicy
 * @param {number | bigint} nowEpoch
 * @param {string[] | null} [revokedKids]
 * @param {string} [issuerAlias]
 * @returns {{ valid: boolean, claims: Record<string, unknown> | null, error: string | null }}
 */
export function verifyOidcJwt(
  rawJwt,
  jwksSnapshot,
  oidcPolicy,
  nowEpoch,
  revokedKids = null,
  issuerAlias = "",
) {
  if (typeof rawJwt !== "string") {
    return { valid: false, claims: null, error: "invalid rawJwt: expected string" };
  }
  let snapshotJson;
  let policyJson;
  try {
    snapshotJson = typeof jwksSnapshot === "string" ? jwksSnapshot : JSON.stringify(jwksSnapshot);
    policyJson = typeof oidcPolicy === "string" ? oidcPolicy : JSON.stringify(oidcPolicy);
  } catch (err) {
    return { valid: false, claims: null, error: `invalid OIDC JSON input: ${err.message}` };
  }
  let epochBigInt;
  try {
    epochBigInt = toU64BigInt(nowEpoch, "nowEpoch");
  } catch (err) {
    return { valid: false, claims: null, error: err.message };
  }
  const revokedJson =
    revokedKids === null || revokedKids === undefined
      ? undefined
      : JSON.stringify(revokedKids.map((k) => String(k)));
  const raw = qadarCore.wasm_verify_oidc_jwt_json(
    rawJwt,
    snapshotJson,
    policyJson,
    epochBigInt,
    revokedJson,
    issuerAlias ? String(issuerAlias) : undefined,
  );
  return JSON.parse(raw);
}

/**
 * Verify an Ed25519-signed dynamic key-set & revocation snapshot in WebAssembly.
 *
 * @param {string | Record<string, unknown>} signedKeySet
 * @param {string} authorityPubkeyHex
 * @param {number | bigint} nowEpoch
 * @returns {{ valid: boolean, error: string | null }}
 */
export function verifySignedKeySet(signedKeySet, authorityPubkeyHex, nowEpoch) {
  if (typeof authorityPubkeyHex !== "string") {
    return { valid: false, error: "invalid authorityPubkeyHex: expected string" };
  }
  let keySetJson;
  try {
    keySetJson = typeof signedKeySet === "string" ? signedKeySet : JSON.stringify(signedKeySet);
  } catch (err) {
    return { valid: false, error: `invalid signedKeySet: ${err.message}` };
  }
  let epochBigInt;
  try {
    epochBigInt = toU64BigInt(nowEpoch, "nowEpoch");
  } catch (err) {
    return { valid: false, error: err.message };
  }
  const raw = qadarCore.wasm_verify_signed_key_set_json(
    keySetJson,
    authorityPubkeyHex,
    epochBigInt,
  );
  return JSON.parse(raw);
}

/** Rule id of the denial returned by sync `verify()` when an async external store is set. */
export const ASYNC_NONCE_STORE_RULE_ID = "async_nonce_store_requires_async_verify";

/** Valid guard rollout modes: `"enforce"` blocks denials, `"audit"` only records them. */
export const GUARD_MODES = Object.freeze(["enforce", "audit"]);

/**
 * Validate a guard `mode`, throwing `TypeError` unless it is `"enforce"` or `"audit"`.
 *
 * @param {unknown} mode
 * @returns {"enforce" | "audit"}
 */
export function validateGuardMode(mode) {
  if (mode !== "enforce" && mode !== "audit") {
    let shown;
    try {
      shown = typeof mode === "string" ? JSON.stringify(mode) : String(mode);
    } catch {
      shown = typeof mode;
    }
    throw new TypeError(`mode must be "enforce" or "audit", got ${shown}`);
  }
  return mode;
}

/**
 * Validate an optional audit-violation callback (`function`, `null` or `undefined`).
 *
 * @param {unknown} callback
 * @returns {Function | null}
 */
export function validateAuditCallback(callback) {
  if (callback === null || callback === undefined) {
    return null;
  }
  if (typeof callback !== "function") {
    throw new TypeError("onAuditViolation must be a function or null");
  }
  return callback;
}

/**
 * Invoke an audit-violation callback without ever letting it break the
 * fail-safe flow: synchronous throws and rejected Promises are swallowed.
 *
 * @param {Function | null} callback
 * @param {Record<string, unknown>} outcome
 */
export function invokeAuditCallback(callback, outcome) {
  if (typeof callback !== "function") {
    return;
  }
  try {
    const result = callback(outcome);
    if (result !== null && typeof result === "object" && typeof result.then === "function") {
      result.then(undefined, () => {});
    }
  } catch {
    // Contained: an audit callback never changes the verdict or blocks the call.
  }
}

const NONCE_STORE_SHAPE_ERROR =
  "nonceStore must provide claimBatch(entries, nowEpoch) (external async store) or " +
  "contains(issuer, nonce, nowEpoch) and recordBatch(entries, nowEpoch) (synchronous store)";

/**
 * Return true when `store` is an external (possibly async) nonce store:
 * an object with a `claimBatch(entries, nowEpoch)` function.
 *
 * @param {unknown} store
 * @returns {boolean}
 */
export function isExternalNonceStore(store) {
  return isPlainObject(store) && typeof store.claimBatch === "function";
}

function errorMessage(err) {
  if (err instanceof Error) return err.message;
  try {
    return String(err);
  } catch {
    return "unknown error";
  }
}

function failClosedOutcome(ruleId, message, entityKey, eventId) {
  return {
    allowed: false,
    violations: [
      {
        rule_id: ruleId,
        entity_key: String(entityKey ?? ""),
        event_id: String(eventId ?? "target_action"),
        seq: 0,
        message,
        witness_event_ids: [],
      },
    ],
    rejected_attestations: [],
    accepted_attestation_count: 0,
  };
}

function isConflictPair(value) {
  return (
    Array.isArray(value) &&
    value.length === 2 &&
    typeof value[0] === "string" &&
    typeof value[1] === "string"
  );
}

/**
 * Deny `outcome` in place for a replay conflict on one admitted entry.
 * `conflict` selects the admitted entry; an unknown pair falls back to the first.
 */
function applyReplayConflict(outcome, acceptedEntries, conflict, entityKey, eventId) {
  const pair = isConflictPair(conflict)
    ? conflict
    : [acceptedEntries[0].issuer, acceptedEntries[0].nonce];
  const matched =
    acceptedEntries.find((e) => e.issuer === pair[0] && e.nonce === pair[1]) ?? acceptedEntries[0];
  outcome.allowed = false;
  outcome.accepted_attestation_count = Math.max(0, (outcome.accepted_attestation_count ?? 0) - 1);
  outcome.rejected_attestations = [
    ...(outcome.rejected_attestations ?? []),
    {
      index: matched.idx,
      issuer: matched.issuer,
      predicate: matched.predicate,
      nonce: matched.nonce,
      reason: "replay_nonce",
    },
  ];
  outcome.violations = [
    ...(outcome.violations ?? []),
    {
      rule_id: "replay_protection",
      entity_key: String(entityKey ?? ""),
      event_id: String(eventId ?? "target_action"),
      seq: 0,
      message: "Concurrent replay detected while committing consumed nonces; action rejected fail-closed",
      witness_event_ids: [`att:${matched.issuer}:${matched.nonce}`],
    },
  ];
  return outcome;
}

/** Deny `outcome` in place because the external nonce store failed. */
function applyStoreError(outcome, message, entityKey, eventId) {
  outcome.allowed = false;
  outcome.violations = [
    ...(outcome.violations ?? []),
    {
      rule_id: "nonce_store_error",
      entity_key: String(entityKey ?? ""),
      event_id: String(eventId ?? "target_action"),
      seq: 0,
      message: `${message}; action rejected fail-closed`,
      witness_event_ids: [],
    },
  ];
  return outcome;
}

/**
 * Receiver-side stateful Proof-Carrying Action guard backed by qadar-core WASM.
 *
 * Pins trusted issuer Ed25519 / P-256 public keys, tracks consumed
 * `(issuer, nonce)` pairs, and delegates cryptographic + temporal verification
 * to `wasm_verify_action_json`. Replay state lives in one of:
 *
 * - the built-in in-memory store (default), or a caller-supplied synchronous
 *   `{ contains, recordBatch }` adapter: use `verify()` (O(k) pre-check +
 *   atomic batch commit), or
 * - an external, possibly async `{ claimBatch, contains? }` store shared by
 *   many processes or pods: use `await verifyAndClaimAsync()`, which runs the
 *   full WASM verification first and then claims every admitted
 *   `(issuer, nonce, exp)` in one `claimBatch` call (the only replay authority).
 */
export class QadarWasmGuard {
  /**
   * @param {{
   *   trustedIssuers?: Record<string, string>,
   *   rules?: Array<Record<string, unknown>>,
   *   webauthnPolicy?: Record<string, unknown> | null,
   *   expectedAud?: string,
   *   maxTtlSecs?: number | bigint | null,
   *   nonceStore?: {
   *     contains: (issuer: string, nonce: string, nowEpoch: number) => boolean,
   *     recordBatch: (entries: Array<[string, string, number]>, nowEpoch: number) => { ok: boolean, conflict?: [string, string] | null },
   *   } | {
   *     claimBatch: (entries: Array<[string, string, number]>, nowEpoch: number) => { ok: boolean, conflict?: [string, string] | null } | Promise<{ ok: boolean, conflict?: [string, string] | null }>,
   *     contains?: (issuer: string, nonce: string, nowEpoch: number) => boolean | Promise<boolean>,
   *   } | null,
   *   mode?: "enforce" | "audit",
   *   onAuditViolation?: ((outcome: Record<string, unknown>) => unknown) | null,
   * }} options
   */
  constructor({
    trustedIssuers = {},
    rules = [],
    webauthnPolicy = null,
    expectedAud = "",
    maxTtlSecs = null,
    nonceStore = null,
    revokedKids = [],
    oidcPolicies = {},
    jwksSnapshots = {},
    mode = "enforce",
    onAuditViolation = null,
  } = {}) {
    const guardMode = validateGuardMode(mode);
    const auditCallback = validateAuditCallback(onAuditViolation);
    if (!isPlainObject(trustedIssuers)) {
      throw new TypeError("trustedIssuers must be a plain object mapping issuerId -> pubkeyHex");
    }
    if (!Array.isArray(rules)) {
      throw new TypeError("rules must be an array of RuleSpec objects");
    }
    if (typeof expectedAud !== "string") {
      throw new TypeError("expectedAud must be a string");
    }
    if (maxTtlSecs !== null && maxTtlSecs !== undefined) {
      toU64BigInt(maxTtlSecs, "maxTtlSecs");
    }
    if (!Array.isArray(revokedKids)) {
      throw new TypeError("revokedKids must be an array of strings");
    }
    if (!isPlainObject(oidcPolicies)) {
      throw new TypeError("oidcPolicies must be a plain object mapping issuer -> GithubOidcPolicy");
    }
    if (!isPlainObject(jwksSnapshots)) {
      throw new TypeError("jwksSnapshots must be a plain object mapping issuer -> JwksSnapshot");
    }
    const external = isExternalNonceStore(nonceStore);
    if (nonceStore !== null && nonceStore !== undefined) {
      if (!isPlainObject(nonceStore)) {
        throw new TypeError(NONCE_STORE_SHAPE_ERROR);
      }
      if (external) {
        if (nonceStore.contains !== undefined && typeof nonceStore.contains !== "function") {
          throw new TypeError("nonceStore.contains must be a function when provided");
        }
      } else if (
        typeof nonceStore.contains !== "function" ||
        typeof nonceStore.recordBatch !== "function"
      ) {
        throw new TypeError(NONCE_STORE_SHAPE_ERROR);
      }
    }
    /** @type {Record<string, string>} */
    this.trustedIssuers = {};
    for (const [k, v] of Object.entries(trustedIssuers)) {
      this.trustedIssuers[String(k)] = String(v);
    }
    this.rules = structuredClone(rules);
    /** @type {Record<string, unknown> | null} */
    this.webauthnPolicy = normalizePolicyObject(webauthnPolicy);
    /** @type {string} */
    this.expectedAud = expectedAud;
    /** @type {number | null} */
    this.maxTtlSecs =
      maxTtlSecs === null || maxTtlSecs === undefined ? null : Number(toU64BigInt(maxTtlSecs, "maxTtlSecs"));
    /** @type {Set<string>} */
    this.revokedKids = new Set(revokedKids.map((k) => String(k).trim()).filter(Boolean));
    /** @type {Record<string, Record<string, unknown>>} */
    this.oidcPolicies = structuredClone(oidcPolicies);
    /** @type {Record<string, Record<string, unknown>>} */
    this.jwksSnapshots = structuredClone(jwksSnapshots);
    /** @type {Map<string, number>} */
    this._lastKeySetSeq = new Map();
    /** @type {"enforce" | "audit"} */
    this._mode = guardMode;
    /** @type {Function | null} */
    this._onAuditViolation = auditCallback;
    /** @type {Map<string, [string, string, number]>} */
    this._consumedNonces = new Map();
    /** External async store (`claimBatch`), or null for the synchronous modes. */
    this._externalNonceStore = external ? nonceStore : null;
    this._nonceStore = nonceStore && !external ? nonceStore : {
      contains: (issuer, nonce, nowEpoch) => {
        const entry = this._consumedNonces.get(JSON.stringify([issuer, nonce]));
        if (!entry) return false;
        return entry[2] > nowEpoch;
      },
      recordBatch: (entries, _nowEpoch) => {
        const seen = new Set();
        for (const [issuer, nonce] of entries) {
          const k = JSON.stringify([issuer, nonce]);
          if (this._consumedNonces.has(k) || seen.has(k)) {
            return { ok: false, conflict: [issuer, nonce] };
          }
          seen.add(k);
        }
        for (const [issuer, nonce, exp] of entries) {
          this._consumedNonces.set(JSON.stringify([issuer, nonce]), [issuer, nonce, exp]);
        }
        return { ok: true, conflict: null };
      },
    };
  }

  /**
   * Guard rollout mode: `"enforce"` (default) or `"audit"` (shadow mode).
   * @returns {"enforce" | "audit"}
   */
  get mode() {
    return this._mode;
  }

  /**
   * Read-only snapshot of consumed `[issuer, nonce]` pairs in the built-in store.
   * @returns {Array<[string, string]>}
   */
  get consumedNonces() {
    return [...this._consumedNonces.values()].map(([iss, nonce]) => [iss, nonce]);
  }

  /**
   * True when an external async `{ claimBatch }` store is configured; callers
   * must then use `verifyAndClaimAsync()` (sync `verify()` fails closed).
   * @returns {boolean}
   */
  get hasExternalNonceStore() {
    return this._externalNonceStore !== null;
  }

  /**
   * Verify and apply an Ed25519-signed dynamic key-set & revocation snapshot.
   *
   * @param {Record<string, unknown>} signedKeySet
   * @param {string} authorityPubkeyHex
   * @param {number | bigint} [nowEpoch]
   * @returns {{ valid: boolean, error: string | null }}
   */
  applySignedKeySet(signedKeySet, authorityPubkeyHex, nowEpoch = Math.floor(Date.now() / 1000)) {
    const status = verifySignedKeySet(signedKeySet, authorityPubkeyHex, nowEpoch);
    if (!status.valid) {
      return status;
    }
    const payload = signedKeySet?.payload;
    if (!isPlainObject(payload)) {
      return { valid: false, error: "signedKeySet missing payload object" };
    }
    const authorityId = String(payload.issuer ?? "");
    const seq = Number(payload.seq ?? 0);
    const prevSeq = this._lastKeySetSeq.get(authorityId);
    if (prevSeq !== undefined && seq <= prevSeq) {
      return { valid: false, error: `stale signed key set seq=${seq} <= last_applied=${prevSeq}` };
    }
    if (isPlainObject(payload.trusted_issuers)) {
      for (const [k, v] of Object.entries(payload.trusted_issuers)) {
        this.trustedIssuers[String(k)] = String(v);
      }
    }
    if (Array.isArray(payload.revoked_kids)) {
      for (const kid of payload.revoked_kids) {
        const cleaned = String(kid).trim();
        if (cleaned) this.revokedKids.add(cleaned);
      }
    }
    this._lastKeySetSeq.set(authorityId, seq);
    return { valid: true, error: null };
  }

  /**
   * Verify a proposed side-effecting tool action against its proof bundle.
   *
   * Strictly fail-closed: malformed proof inputs or WASM deserialization errors
   * return `{ allowed: false, ... }` without throwing. When an external async
   * `nonceStore` (`claimBatch`) is configured this synchronous method cannot
   * claim nonces atomically and always denies (rule id
   * `async_nonce_store_requires_async_verify`); use `verifyAndClaimAsync()`.
   *
   * @param {{
   *   tool: string,
   *   entityKey: string,
   *   stateHash?: string,
   *   proof?: string | { attestations: Array<Record<string, unknown>> } | Array<Record<string, unknown>> | null,
   *   nowEpoch?: number,
   *   runId?: string,
   *   eventId?: string,
   *   actionHash?: string,
   *   contextEvents?: Array<Record<string, unknown>>,
   *   webauthnPolicy?: Record<string, unknown> | null,
   *   expectedAud?: string,
   *   maxTtlSecs?: number | bigint | null,
   * }} params
   * @returns {Record<string, unknown> & { allowed: boolean, mode: "enforce" | "audit", wouldBlock: boolean }}
   *   Every outcome carries `mode` and `wouldBlock` (`allowed !== true`);
   *   `allowed` stays truthful in audit mode. In audit mode a denied outcome
   *   is also passed to `onAuditViolation` (a throwing callback is contained).
   */
  verify(params) {
    return this._finalizeOutcome(this._verifyRaw(params));
  }

  /**
   * Stamp `mode` / `wouldBlock` on an outcome and, in audit mode, report a
   * denial to `onAuditViolation` (with a copy, so the callback cannot alter
   * the verdict returned to the caller).
   */
  _finalizeOutcome(outcome) {
    const allowed = outcome.allowed === true;
    outcome.allowed = allowed;
    outcome.mode = this._mode;
    outcome.wouldBlock = !allowed;
    if (this._mode === "audit" && !allowed && this._onAuditViolation !== null) {
      let snapshot;
      try {
        snapshot = structuredClone(outcome);
      } catch {
        snapshot = { ...outcome };
      }
      invokeAuditCallback(this._onAuditViolation, snapshot);
    }
    return outcome;
  }

  /** `verify()` without the `mode` / `wouldBlock` stamp or the audit callback. */
  _verifyRaw(params) {
    if (this._externalNonceStore !== null) {
      return failClosedOutcome(
        ASYNC_NONCE_STORE_RULE_ID,
        "QadarWasmGuard is configured with an external async nonceStore (claimBatch); " +
          "the synchronous verify() cannot claim nonces atomically. " +
          "Use `await guard.verifyAndClaimAsync(params)` instead.",
        params?.entityKey,
        params?.eventId,
      );
    }
    const stage = this._verifyStage(params, { replayPrecheck: true });
    if (stage.done) {
      return stage.outcome;
    }
    const { outcome, acceptedEntries, effectiveNow, entityKey, eventId } = stage;

    // Atomically consume all accepted (issuer, nonce, exp) tuples once the
    // action is authorized so no sibling nonce is partially burned on race.
    if (acceptedEntries.length > 0) {
      const batchResult = this._nonceStore.recordBatch(
        acceptedEntries.map((e) => [e.issuer, e.nonce, e.exp]),
        effectiveNow,
      );
      if (!batchResult || batchResult.ok !== true) {
        applyReplayConflict(outcome, acceptedEntries, batchResult?.conflict, entityKey, eventId);
      }
    }

    return outcome;
  }

  /**
   * Verify a proposed action and atomically claim its admitted nonces.
   *
   * With an external `nonceStore` (`claimBatch`): the bundle is verified in
   * WASM first (an invalid or denied bundle never reaches the store), then all
   * admitted `[issuer, nonce, exp]` entries are claimed with one awaited
   * `claimBatch(entries, nowEpoch)` call. `contains` is never called. A
   * result other than `{ ok: true }` denies the action: `{ ok: false }` is a
   * replay (`replay_nonce` / `replay_protection`); a throw, a rejection or a
   * malformed result is a store failure (`nonce_store_error`).
   *
   * Without an external store this resolves to the same outcome as `verify()`.
   * The returned Promise never rejects.
   *
   * @param {Parameters<QadarWasmGuard["verify"]>[0]} params
   * @returns {Promise<ReturnType<QadarWasmGuard["verify"]>>}
   */
  async verifyAndClaimAsync(params) {
    return this._finalizeOutcome(await this._verifyAndClaimRaw(params));
  }

  /** `verifyAndClaimAsync()` without the `mode` / `wouldBlock` stamp or the audit callback. */
  async _verifyAndClaimRaw(params) {
    const store = this._externalNonceStore;
    const entityKeyHint = isPlainObject(params) ? params.entityKey : undefined;
    const eventIdHint = isPlainObject(params) ? params.eventId : undefined;
    if (store === null) {
      try {
        return this._verifyRaw(params);
      } catch (err) {
        return failClosedOutcome("verify_error", errorMessage(err), entityKeyHint, eventIdHint);
      }
    }

    let stage;
    try {
      stage = this._verifyStage(params, { replayPrecheck: false });
    } catch (err) {
      return failClosedOutcome("verify_error", errorMessage(err), entityKeyHint, eventIdHint);
    }
    if (stage.done) {
      return stage.outcome;
    }
    const { outcome, acceptedEntries, effectiveNow, entityKey, eventId } = stage;
    if (acceptedEntries.length === 0) {
      return outcome;
    }

    let result;
    try {
      result = await store.claimBatch(
        acceptedEntries.map((e) => [e.issuer, e.nonce, e.exp]),
        effectiveNow,
      );
    } catch (err) {
      return applyStoreError(
        outcome,
        `nonceStore.claimBatch failed: ${errorMessage(err)}`,
        entityKey,
        eventId,
      );
    }
    if (isPlainObject(result) && result.ok === true) {
      return outcome;
    }
    if (isPlainObject(result) && result.ok === false) {
      return applyReplayConflict(outcome, acceptedEntries, result.conflict, entityKey, eventId);
    }
    let shown;
    try {
      shown = JSON.stringify(result);
    } catch {
      shown = typeof result;
    }
    return applyStoreError(
      outcome,
      `nonceStore.claimBatch returned a malformed result (${shown}); expected { ok: boolean }`,
      entityKey,
      eventId,
    );
  }

  /**
   * Alias of `verifyAndClaimAsync()`.
   *
   * @param {Parameters<QadarWasmGuard["verify"]>[0]} params
   * @returns {Promise<ReturnType<QadarWasmGuard["verify"]>>}
   */
  verifyAsync(params) {
    return this.verifyAndClaimAsync(params);
  }

  /**
   * Shared pre-claim stage: normalize inputs, optionally pre-check replay
   * against the synchronous store, run WASM verification, and collect the
   * admitted attestations. Returns `{ done: true, outcome }` when the request
   * is already decided (fail-closed or denied), else the allowed outcome with
   * its admitted entries.
   */
  _verifyStage(
    {
      tool,
      entityKey,
      stateHash = "",
      proof = null,
      nowEpoch = Math.floor(Date.now() / 1000),
      runId = "",
      eventId = "target_action",
      actionHash = "",
      contextEvents = [],
      webauthnPolicy = undefined,
      expectedAud = undefined,
      maxTtlSecs = undefined,
      revokedKids = undefined,
      jwksSnapshots = undefined,
    },
    { replayPrecheck },
  ) {
    const failClosed = (ruleId, message) => ({
      done: true,
      outcome: failClosedOutcome(ruleId, message, entityKey, eventId),
    });

    let effectiveNow;
    try {
      effectiveNow = Number(toU64BigInt(nowEpoch, "nowEpoch"));
    } catch (err) {
      return failClosed("invalid_epoch", err.message);
    }

    let attestations;
    if (proof === null || proof === undefined) {
      attestations = [];
    } else if (typeof proof === "string") {
      try {
        attestations = parseProofHeader(proof).attestations;
      } catch (err) {
        return failClosed("proof_parse_error", err.message);
      }
    } else if (Array.isArray(proof)) {
      if (!proof.every(isPlainObject)) {
        return failClosed("proof_parse_error", "Malformed proof array: all elements must be objects");
      }
      attestations = proof;
    } else if (isPlainObject(proof)) {
      if (!Array.isArray(proof.attestations) || !proof.attestations.every(isPlainObject)) {
        return failClosed(
          "proof_parse_error",
          "Malformed ProofBundle: 'attestations' must be an array of objects",
        );
      }
      attestations = proof.attestations;
    } else {
      return failClosed("proof_parse_error", `Unsupported proof type: ${typeof proof}`);
    }

    if (!Array.isArray(contextEvents)) {
      return failClosed("invalid_context_events", "contextEvents must be an array");
    }

    let effectiveWebAuthnPolicy;
    try {
      effectiveWebAuthnPolicy =
        webauthnPolicy !== undefined
          ? normalizePolicyObject(webauthnPolicy)
          : this.webauthnPolicy;
    } catch (err) {
      return failClosed("invalid_webauthn_policy", err.message);
    }

    const effectiveAud = expectedAud !== undefined ? String(expectedAud) : this.expectedAud;
    let effectiveMaxTtl = this.maxTtlSecs;
    if (maxTtlSecs !== undefined) {
      if (maxTtlSecs === null) {
        effectiveMaxTtl = null;
      } else {
        try {
          effectiveMaxTtl = Number(toU64BigInt(maxTtlSecs, "maxTtlSecs"));
        } catch (err) {
          return failClosed("invalid_max_ttl", err.message);
        }
      }
    }

    // O(k) bundle-only replay pre-check against the synchronous nonce store.
    // In external-store mode claimBatch is the only replay authority.
    const bundleConsumed = [];
    if (replayPrecheck) {
      const checkedKeys = new Set();
      for (const att of attestations) {
        const payload = att?.payload;
        if (isPlainObject(payload)) {
          const issuer = typeof payload.issuer === "string" ? payload.issuer : "";
          const nonce = typeof payload.nonce === "string" ? payload.nonce : "";
          const key = JSON.stringify([issuer, nonce]);
          if (issuer && nonce && !checkedKeys.has(key)) {
            checkedKeys.add(key);
            if (this._nonceStore.contains(issuer, nonce, effectiveNow)) {
              bundleConsumed.push([issuer, nonce]);
            }
          }
        }
      }
    }

    const request = {
      trusted_issuers: this.trustedIssuers,
      attestations,
      target_action: {
        tool: String(tool ?? ""),
        entity_key: String(entityKey ?? ""),
        state_hash: String(stateHash ?? ""),
        run_id: String(runId ?? ""),
        event_id: String(eventId ?? "target_action"),
        action_hash: String(actionHash ?? ""),
      },
      rules: this.rules,
      now_epoch: effectiveNow,
      consumed_nonces: bundleConsumed,
      context_events: contextEvents,
    };
    if (effectiveWebAuthnPolicy !== null) {
      request.webauthn_policy = effectiveWebAuthnPolicy;
    }
    if (effectiveAud.length > 0) {
      request.expected_aud = effectiveAud;
    }
    if (effectiveMaxTtl !== null) {
      request.max_ttl_secs = effectiveMaxTtl;
    }

    const effectiveRevoked = new Set(this.revokedKids);
    if (Array.isArray(revokedKids)) {
      for (const k of revokedKids) {
        const cleaned = String(k).trim();
        if (cleaned) effectiveRevoked.add(cleaned);
      }
    }
    if (effectiveRevoked.size > 0) {
      request.revoked_kids = [...effectiveRevoked].sort();
    }
    if (Object.keys(this.oidcPolicies).length > 0) {
      request.oidc_policies = this.oidcPolicies;
    }
    const effectiveJwks = { ...this.jwksSnapshots };
    if (isPlainObject(jwksSnapshots)) {
      for (const [k, v] of Object.entries(jwksSnapshots)) {
        effectiveJwks[String(k)] = v;
      }
    }
    if (Object.keys(effectiveJwks).length > 0) {
      request.jwks_snapshots = effectiveJwks;
    }

    let rawOutcome;
    try {
      rawOutcome = qadarCore.wasm_verify_action_json(JSON.stringify(request));
    } catch (err) {
      return failClosed("wasm_verify_error", String(err));
    }

    const outcome = JSON.parse(rawOutcome);
    if (outcome.allowed !== true) {
      return { done: true, outcome };
    }

    // Admitted attestations: every request attestation not rejected by WASM.
    const rejectedIndices = new Set(
      (outcome.rejected_attestations ?? []).map((r) => r.index),
    );
    const acceptedEntries = [];
    for (let idx = 0; idx < attestations.length; idx += 1) {
      if (rejectedIndices.has(idx)) continue;
      const payload = attestations[idx]?.payload;
      if (isPlainObject(payload)) {
        const issuer = typeof payload.issuer === "string" ? payload.issuer : "";
        const nonce = typeof payload.nonce === "string" ? payload.nonce : "";
        const predicate = typeof payload.predicate === "string" ? payload.predicate : "";
        const exp = typeof payload.exp === "number" ? payload.exp : Number(payload.exp ?? 0);
        if (issuer && nonce) {
          acceptedEntries.push({ idx, issuer, predicate, nonce, exp });
        }
      }
    }

    return {
      done: false,
      outcome,
      acceptedEntries,
      effectiveNow,
      entityKey,
      eventId,
    };
  }
}

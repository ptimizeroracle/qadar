/**
 * Zero-dependency Node.js/WASM Proof-Carrying Agent Action verifier backed by
 * qadar-core compiled to wasm32-unknown-unknown.
 */
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const qadarCore = require("../pkg/qadar_core.js");

const utf8StrictDecoder = new TextDecoder("utf-8", { fatal: true });
const BASE64URL_RE = /^[A-Za-z0-9_-]+={0,2}$/;
const MAX_U64 = (1n << 64n) - 1n;

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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
 * Receiver-side stateful Proof-Carrying Action guard backed by qadar-core WASM.
 *
 * Pins trusted issuer Ed25519 public keys, tracks consumed `(issuer, nonce)` pairs
 * across calls to block replay attacks, and delegates cryptographic + temporal
 * verification to `wasm_verify_action_json`.
 */
export class QadarWasmGuard {
  /**
   * @param {{
   *   trustedIssuers?: Record<string, string>,
   *   rules?: Array<Record<string, unknown>>,
   *   webauthnPolicy?: Record<string, unknown> | null,
   * }} options
   */
  constructor({ trustedIssuers = {}, rules = [], webauthnPolicy = null } = {}) {
    if (!isPlainObject(trustedIssuers)) {
      throw new TypeError("trustedIssuers must be a plain object mapping issuerId -> pubkeyHex");
    }
    if (!Array.isArray(rules)) {
      throw new TypeError("rules must be an array of RuleSpec objects");
    }
    /** @type {Record<string, string>} */
    this.trustedIssuers = {};
    for (const [k, v] of Object.entries(trustedIssuers)) {
      this.trustedIssuers[String(k)] = String(v);
    }
    this.rules = structuredClone(rules);
    /** @type {Record<string, unknown> | null} */
    this.webauthnPolicy = normalizePolicyObject(webauthnPolicy);
    /** @type {Map<string, [string, string]>} */
    this._consumedNonces = new Map();
  }

  /**
   * Read-only snapshot of consumed `[issuer, nonce]` pairs.
   * @returns {Array<[string, string]>}
   */
  get consumedNonces() {
    return [...this._consumedNonces.values()].map(([iss, nonce]) => [iss, nonce]);
  }

  /**
   * Verify a proposed side-effecting tool action against its proof bundle.
   *
   * Strictly fail-closed: malformed proof inputs or WASM deserialization errors
   * return `{ allowed: false, ... }` without throwing.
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
   * }} params
   */
  verify({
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
  }) {
    const failClosed = (ruleId, message) => ({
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

    const sortedConsumed = [...this._consumedNonces.values()].sort((a, b) => {
      if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
      if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
      return 0;
    });

    let effectiveWebAuthnPolicy;
    try {
      effectiveWebAuthnPolicy =
        webauthnPolicy !== undefined
          ? normalizePolicyObject(webauthnPolicy)
          : this.webauthnPolicy;
    } catch (err) {
      return failClosed("invalid_webauthn_policy", err.message);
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
      consumed_nonces: sortedConsumed,
      context_events: contextEvents,
    };
    if (effectiveWebAuthnPolicy !== null) {
      request.webauthn_policy = effectiveWebAuthnPolicy;
    }

    let rawOutcome;
    try {
      rawOutcome = qadarCore.wasm_verify_action_json(JSON.stringify(request));
    } catch (err) {
      return failClosed("wasm_verify_error", String(err));
    }

    const outcome = JSON.parse(rawOutcome);

    // Consume all accepted (issuer, nonce) pairs once the action is authorized
    // so the same attestations can never be replayed on subsequent calls.
    if (outcome.allowed === true) {
      const rejectedIndices = new Set(
        (outcome.rejected_attestations ?? []).map((r) => r.index),
      );
      for (let idx = 0; idx < attestations.length; idx += 1) {
        if (rejectedIndices.has(idx)) continue;
        const payload = attestations[idx]?.payload;
        if (isPlainObject(payload)) {
          const issuer = typeof payload.issuer === "string" ? payload.issuer : "";
          const nonce = typeof payload.nonce === "string" ? payload.nonce : "";
          if (issuer && nonce) {
            this._consumedNonces.set(JSON.stringify([issuer, nonce]), [issuer, nonce]);
          }
        }
      }
    }

    return outcome;
  }
}

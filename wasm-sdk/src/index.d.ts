export interface AttestationPayload {
  action_hash: string;
  aud?: string;
  entity_key: string;
  exp: number;
  issuer: string;
  nonce: string;
  predicate: string;
  run_id: string;
  seq: number;
  state_hash: string;
  status: "ok" | "error" | "denied" | "unknown";
}

export interface WebAuthnAssertion {
  authenticator_data_hex: string;
  client_data_json: string;
  signature_hex: string;
}

export interface SignedAttestation {
  payload: AttestationPayload;
  signature_hex: string;
  alg?: "" | "ed25519" | "webauthn-es256" | "github-oidc-rs256";
  kid?: string;
  webauthn?: WebAuthnAssertion | null;
  oidc_jwt?: string | null;
}

export interface JwkKey {
  kid: string;
  kty: string;
  alg?: string;
  use?: string;
  n: string;
  e: string;
}

export interface JwksSnapshot {
  issuer: string;
  keys: JwkKey[];
  expires_at: number;
}

export interface GithubOidcPolicy {
  expected_aud: string;
  expected_issuer?: string;
  repository_owner?: string;
  repository_owner_id?: string;
  repository_id?: string;
  repository?: string;
  git_ref?: string;
  sha?: string;
  job_workflow_ref?: string;
  leeway_secs?: number;
}

export interface KeySetPayload {
  exp: number;
  issued_at: number;
  issuer: string;
  revoked_kids: string[];
  seq: number;
  trusted_issuers: Record<string, string>;
}

export interface SignedKeySet {
  payload: KeySetPayload;
  signature_hex: string;
}

export interface VerifyOidcStatus {
  valid: boolean;
  claims: Record<string, unknown> | null;
  error: string | null;
}

export interface ProofBundle {
  attestations: SignedAttestation[];
}

export interface WebAuthnPolicy {
  expected_rp_id: string;
  expected_origins?: string[];
  expected_origin?: string;
  allow_subdomains?: boolean;
  require_uv?: boolean;
  allow_cross_origin?: boolean;
  expected_top_origins?: string[];
  stored_sign_count?: number | null;
  expected_backup_eligible?: boolean | null;
}

export interface RuleViolation {
  rule_id: string;
  entity_key: string;
  event_id: string;
  seq: number;
  message: string;
  witness_event_ids: string[];
}

export interface RejectedAttestation {
  index: number;
  issuer: string;
  predicate: string;
  nonce: string;
  reason: string;
}

export interface VerifyOutcome {
  allowed: boolean;
  violations: RuleViolation[];
  rejected_attestations: RejectedAttestation[];
  accepted_attestation_count: number;
}

/** Guard rollout mode: `"enforce"` blocks denied actions, `"audit"` only records them. */
export type GuardMode = "enforce" | "audit";

/**
 * Outcome returned by `QadarWasmGuard.verify()` / `verifyAndClaimAsync()`.
 * `allowed` stays truthful in audit mode; `wouldBlock` is `allowed !== true`.
 */
export interface GuardVerifyOutcome extends VerifyOutcome {
  mode: GuardMode;
  wouldBlock: boolean;
}

/** Callback invoked with a denied outcome in audit mode. Throws are contained. */
export type AuditViolationCallback = (outcome: GuardVerifyOutcome) => unknown;

/** Denied call reported by `createMcpHandler({ mode: "audit" })`. */
export interface McpAuditViolation extends GuardVerifyOutcome {
  allowed: false;
  mode: "audit";
  wouldBlock: true;
  missing_proof: boolean;
  tool: string;
  entity_key: string;
  state_hash: string;
}

/** Audit-mode fields added to `createMcpHandler` tool results. */
export interface McpAuditFields {
  audit_mode: true;
  would_block: boolean;
  allowed: boolean;
  missing_proof: boolean;
  violations: RuleViolation[];
  rejected_attestations: RejectedAttestation[];
}

/** Valid `GuardMode` values. */
export const GUARD_MODES: readonly GuardMode[];
/** Return `mode` when it is a valid `GuardMode`; throw `TypeError` otherwise. */
export function validateGuardMode(mode: unknown): GuardMode;
/** Return `callback` (a function) or `null`; throw `TypeError` for anything else. */
export function validateAuditCallback<T extends (...args: never[]) => unknown>(
  callback: T | null | undefined,
): T | null;
/** Call `callback(outcome)`, swallowing throws and rejected Promises. */
export function invokeAuditCallback<T>(
  callback: ((outcome: T) => unknown) | null | undefined,
  outcome: T,
): void;

export interface VerifyStatus {
  valid: boolean;
  error: string | null;
}

export interface TraceEvalResult {
  passed: boolean;
  violations: RuleViolation[];
  event_count: number;
}

export interface NonceStoreAdapter {
  contains(issuer: string, nonce: string, nowEpoch: number): boolean;
  recordBatch(
    entries: Array<[string, string, number]>,
    nowEpoch: number,
  ): { ok: boolean; conflict?: [string, string] | null };
}

/** One admitted attestation nonce: `[issuer, nonce, exp]` (exp in Unix epoch seconds). */
export type NonceEntry = [issuer: string, nonce: string, exp: number];

/**
 * Result of an atomic `ExternalNonceStore.claimBatch` call. `ok` is `true`
 * only when the store claimed every entry atomically; on `ok: false` the store
 * must hold zero entries of the batch and may report the conflicting pair.
 */
export interface BatchClaimResult {
  ok: boolean;
  conflict?: [string, string] | null;
}

/**
 * External, possibly async, replay store shared by many processes or pods
 * (e.g. Redis or PostgreSQL). `claimBatch` is the only replay authority: it
 * must claim all entries of one bundle atomically, or none. A throw, a
 * rejection, or any result other than `{ ok: true }` denies the action.
 */
export interface ExternalNonceStore {
  claimBatch(
    entries: NonceEntry[],
    nowEpoch: number,
  ): BatchClaimResult | Promise<BatchClaimResult>;
  contains?(issuer: string, nonce: string, nowEpoch: number): boolean | Promise<boolean>;
}

export interface QadarWasmGuardOptions {
  trustedIssuers?: Record<string, string>;
  rules?: Array<Record<string, unknown>>;
  webauthnPolicy?: WebAuthnPolicy | null;
  expectedAud?: string;
  maxTtlSecs?: number | bigint | null;
  nonceStore?: NonceStoreAdapter | ExternalNonceStore | null;
  revokedKids?: string[];
  oidcPolicies?: Record<string, GithubOidcPolicy>;
  jwksSnapshots?: Record<string, JwksSnapshot>;
  /** Default `"enforce"`. Any other value than `"enforce"` / `"audit"` throws `TypeError`. */
  mode?: GuardMode;
  /** Called once per denied outcome in audit mode; throws are contained. */
  onAuditViolation?: AuditViolationCallback | null;
}

export interface VerifyParams {
  tool: string;
  entityKey: string;
  stateHash?: string;
  proof?: string | ProofBundle | SignedAttestation[] | null;
  nowEpoch?: number;
  runId?: string;
  eventId?: string;
  actionHash?: string;
  contextEvents?: Array<Record<string, unknown>>;
  webauthnPolicy?: WebAuthnPolicy | null;
  expectedAud?: string;
  maxTtlSecs?: number | bigint | null;
  revokedKids?: string[];
  jwksSnapshots?: Record<string, JwksSnapshot>;
}

export function wasmVersion(): string;
export function computeActionHash(params: Record<string, unknown>): string;
export function parseProofHeader(headerVal: string): ProofBundle;
export function verifyAttestation(
  envelope: string | SignedAttestation,
  pubkeyHex: string,
  nowEpoch: number | bigint,
  webauthnPolicy?: string | WebAuthnPolicy | null,
): VerifyStatus;
export function verifyWebAuthn(
  assertion: string | WebAuthnAssertion,
  pubkeySec1Hex: string,
  expectedChallengeB64url: string,
  policy: string | WebAuthnPolicy,
): VerifyStatus;
export function verifyReceipt(
  receipt: string | Record<string, unknown>,
  pubkeyHex: string,
): VerifyStatus;
export function evaluateTrace(
  events: Array<Record<string, unknown>> | string,
  rules: Array<Record<string, unknown>> | string,
): TraceEvalResult;
export function verifyOidcJwt(
  rawJwt: string,
  jwksSnapshot: string | JwksSnapshot,
  oidcPolicy: string | GithubOidcPolicy,
  nowEpoch: number | bigint,
  revokedKids?: string[] | null,
  issuerAlias?: string,
): VerifyOidcStatus;
export function verifySignedKeySet(
  signedKeySet: string | SignedKeySet,
  authorityPubkeyHex: string,
  nowEpoch: number | bigint,
): VerifyStatus;

/** Rule id of the denial that sync `verify()` returns when an external async store is set. */
export const ASYNC_NONCE_STORE_RULE_ID: "async_nonce_store_requires_async_verify";
/** True when `store` has a `claimBatch` function (external async store mode). */
export function isExternalNonceStore(store: unknown): store is ExternalNonceStore;

export class QadarWasmGuard {
  trustedIssuers: Record<string, string>;
  rules: Array<Record<string, unknown>>;
  webauthnPolicy: Record<string, unknown> | null;
  expectedAud: string;
  maxTtlSecs: number | null;
  revokedKids: Set<string>;
  oidcPolicies: Record<string, GithubOidcPolicy>;
  jwksSnapshots: Record<string, JwksSnapshot>;
  readonly consumedNonces: Array<[string, string]>;
  /** True when an `ExternalNonceStore` (`claimBatch`) is configured. */
  readonly hasExternalNonceStore: boolean;
  /** Guard rollout mode set at construction. */
  readonly mode: GuardMode;
  constructor(options?: QadarWasmGuardOptions);
  applySignedKeySet(
    signedKeySet: SignedKeySet,
    authorityPubkeyHex: string,
    nowEpoch?: number | bigint,
  ): VerifyStatus;
  /**
   * Synchronous verification with the built-in or a `NonceStoreAdapter` store.
   * With an `ExternalNonceStore` it always denies (rule id
   * `async_nonce_store_requires_async_verify`); use `verifyAndClaimAsync`.
   */
  verify(params: VerifyParams): GuardVerifyOutcome;
  /**
   * Verify in WASM, then atomically claim all admitted nonces with one awaited
   * `ExternalNonceStore.claimBatch` call. Without an external store it resolves
   * to the same outcome as `verify`. Never rejects.
   */
  verifyAndClaimAsync(params: VerifyParams): Promise<GuardVerifyOutcome>;
  /** Alias of `verifyAndClaimAsync`. */
  verifyAsync(params: VerifyParams): Promise<GuardVerifyOutcome>;
}

export type FieldResolver =
  | string
  | ((args: Record<string, unknown>, extra?: Record<string, unknown>) => string);

export interface GuardToolConfig {
  tool: string;
  entity: FieldResolver;
  stateHash?: FieldResolver;
  actionHash?: FieldResolver;
  runId?: FieldResolver;
  nowEpoch?: () => number;
}

export class ProofRejectedError extends Error {
  readonly code: number;
  readonly verdict: VerifyOutcome;
  readonly data: {
    code: "ProofRejected";
    allowed: false;
    missing_proof: boolean;
    violations: RuleViolation[];
    rejected_attestations: RejectedAttestation[];
    accepted_attestation_count: number;
  };
  constructor(
    verdict: VerifyOutcome,
    options?: { missingProof?: boolean; message?: string },
  );
}

export function guardMcpToolHandler<
  TArgs extends Record<string, unknown> = Record<string, unknown>,
  TExtra extends Record<string, unknown> = Record<string, unknown>,
  TResult = unknown,
>(
  guard: QadarWasmGuard,
  config: GuardToolConfig,
  handler: (args: TArgs, extra?: TExtra) => TResult | Promise<TResult>,
): (args?: TArgs, extra?: TExtra) => Promise<TResult>;

export function wrapMcpServer<TServer extends Record<string, unknown>>(
  server: TServer,
  guard: QadarWasmGuard,
  toolConfigs: Record<string, Omit<GuardToolConfig, "tool"> & { tool?: string }>,
): TServer;

/** JSON-RPC 2.0 error code returned when a tool call is denied (`ProofRejected`). */
export const PROOF_REJECTED_CODE: -32001;
/** Built-in `deploy.prod` Proof-Carrying Action rule used by `createMcpHandler`. */
export const DEPLOY_PROD_RULE: Readonly<Record<string, unknown>>;

export type JsonRpcId = string | number | null;

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcSuccessResponse {
  jsonrpc: "2.0";
  id: JsonRpcId;
  result: unknown;
}

export interface JsonRpcErrorResponse {
  jsonrpc: "2.0";
  id: JsonRpcId;
  error: JsonRpcErrorObject;
}

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

export interface CreateMcpHandlerOptions {
  trustedIssuers: Record<string, string>;
  nowEpoch?: number | null;
  rules?: Array<Record<string, unknown>>;
  webauthnPolicy?: WebAuthnPolicy | null;
  expectedAud?: string;
  maxTtlSecs?: number | bigint | null;
  nonceStore?: NonceStoreAdapter | ExternalNonceStore | null;
  revokedKids?: string[];
  oidcPolicies?: Record<string, GithubOidcPolicy>;
  jwksSnapshots?: Record<string, JwksSnapshot>;
  /**
   * Default `"enforce"` (`-32001` on a missing proof or denial). `"audit"`
   * runs the tool anyway and adds `McpAuditFields` to `structuredContent`.
   * Any other value throws `TypeError`.
   */
  mode?: GuardMode;
  /** Called once per denied tool call in audit mode; throws are contained. */
  onAuditViolation?: ((violation: McpAuditViolation) => unknown) | null;
}

/** Alias of `CreateMcpHandlerOptions` kept for backward compatibility. */
export type McpHandlerConfig = CreateMcpHandlerOptions;

export type McpMessageHandler = (
  msg: unknown,
) => JsonRpcResponse | null | Promise<JsonRpcResponse | null>;

/**
 * Create a JSON-RPC 2.0 MCP receiver handler. With an `ExternalNonceStore` the
 * handler returns a Promise (that never rejects) for every message; otherwise
 * it returns its response synchronously.
 */
export function createMcpHandler(
  config: McpHandlerConfig & { nonceStore: ExternalNonceStore },
): (msg: unknown) => Promise<JsonRpcResponse | null>;
export function createMcpHandler(
  config: McpHandlerConfig & { nonceStore?: NonceStoreAdapter | null },
): (msg: unknown) => JsonRpcResponse | null;
export function createMcpHandler(config: McpHandlerConfig): McpMessageHandler;

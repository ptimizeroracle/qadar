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
  alg?: "" | "ed25519" | "webauthn-es256";
  kid?: string;
  webauthn?: WebAuthnAssertion | null;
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

export interface QadarWasmGuardOptions {
  trustedIssuers?: Record<string, string>;
  rules?: Array<Record<string, unknown>>;
  webauthnPolicy?: WebAuthnPolicy | null;
  expectedAud?: string;
  maxTtlSecs?: number | bigint | null;
  nonceStore?: NonceStoreAdapter | null;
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

export class QadarWasmGuard {
  trustedIssuers: Record<string, string>;
  rules: Array<Record<string, unknown>>;
  webauthnPolicy: Record<string, unknown> | null;
  expectedAud: string;
  maxTtlSecs: number | null;
  readonly consumedNonces: Array<[string, string]>;
  constructor(options?: QadarWasmGuardOptions);
  verify(params: VerifyParams): VerifyOutcome;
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

#!/usr/bin/env node
/**
 * Line-delimited JSON-RPC 2.0 MCP Receiver Server backed by qadar-core WASM.
 *
 * Exposes `deploy.prod` and verifies `params._meta.qadar_proof` per PCAA SPEC §3.2
 * before executing any side effect. Rejects unauthorized calls with JSON-RPC
 * error code `-32001` (`ProofRejected`).
 *
 * `createMcpHandler({ nonceStore })` accepts an external async replay store
 * (`{ claimBatch, contains? }`, e.g. Redis / Postgres shared by many pods). In
 * that mode the handler returns a Promise and awaits
 * `QadarWasmGuard.verifyAndClaimAsync` before any side effect.
 *
 * `createMcpHandler({ mode: "audit", onAuditViolation })` is a shadow rollout:
 * denied calls (missing proof or denied verdict) are reported to
 * `onAuditViolation` and still execute, returning `structuredContent` with
 * `audit_mode: true`, `would_block: true` and a truthful `allowed: false`.
 *
 * Configuration via environment variables:
 * - `QADAR_TRUSTED_ISSUERS`: JSON object mapping issuer_id -> 64-char hex Ed25519 pubkey
 * - `QADAR_NOW_EPOCH`: optional Unix epoch seconds override for deterministic testing
 */
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

import {
  QadarWasmGuard,
  invokeAuditCallback,
  validateAuditCallback,
  wasmVersion,
} from "./verifier.mjs";

export const PROOF_REJECTED_CODE = -32001;

export const DEPLOY_PROD_RULE = Object.freeze({
  rule_id: "proof_carrying_deploy",
  description:
    "deploy.prod requires verified tests_passed (ci-runner) and human_approved (human-approver) for matching state_hash",
  trigger: {
    tool: "deploy.prod",
  },
  require: {
    op: "and",
    left: {
      op: "once",
      child: {
        op: "atom",
        matcher: {
          kind: "attestation",
          tool: "tests_passed",
          status: "ok",
          issuer: "ci-runner",
          require_verified_sig: true,
        },
      },
    },
    right: {
      op: "once",
      child: {
        op: "atom",
        matcher: {
          kind: "attestation",
          tool: "human_approved",
          status: "ok",
          issuer: "human-approver",
          require_verified_sig: true,
        },
      },
    },
  },
  match_state_hash: true,
});

function formatRejectionSummary(verdict) {
  const parts = [];
  if (Array.isArray(verdict.violations) && verdict.violations.length > 0) {
    parts.push(
      `violations: ${verdict.violations.map((v) => `[${v.rule_id}] ${v.message}`).join("; ")}`,
    );
  }
  if (Array.isArray(verdict.rejected_attestations) && verdict.rejected_attestations.length > 0) {
    parts.push(
      `rejected attestations: ${verdict.rejected_attestations
        .map((r) => `${r.issuer}/${r.predicate} (${r.reason})`)
        .join("; ")}`,
    );
  }
  return parts.length > 0
    ? `ProofRejected: ${parts.join(" | ")}`
    : "ProofRejected: action rejected by QadarWasmGuard";
}

function makeError(id, code, message, data) {
  const error = { code, message };
  if (data !== undefined) {
    error.data = data;
  }
  return { jsonrpc: "2.0", id: id ?? null, error };
}

function makeResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function jsonRpcIdOf(msg) {
  return typeof msg === "object" && msg !== null && !Array.isArray(msg) ? msg.id : null;
}

function errorText(err) {
  return err instanceof Error ? err.message : String(err);
}

/**
 * Create a stateless JSON-RPC request handler backed by a stateful QadarWasmGuard.
 *
 * With no `nonceStore` or a synchronous `{ contains, recordBatch }` store the
 * handler returns its response synchronously (unchanged behaviour). With an
 * external async `{ claimBatch, contains? }` store it returns a Promise for
 * every message; `tools/call` awaits `guard.verifyAndClaimAsync()` and the
 * side effect runs only when every admitted nonce was claimed. The Promise
 * never rejects: a denied verdict is JSON-RPC error `-32001` (`ProofRejected`).
 *
 * `mode` (`"enforce"` default, or `"audit"`; anything else throws `TypeError`):
 * in audit mode a missing proof or denied verdict does not return `-32001`.
 * `onAuditViolation(outcome)` is called once per denied call (a throwing
 * callback is contained) and the tool runs, returning `structuredContent`
 * with `audit_mode: true`, `would_block`, `allowed` (truthful),
 * `missing_proof`, `violations` and `rejected_attestations`. Nonces are
 * claimed only for allowed verdicts, exactly as in enforce mode.
 *
 * @param {{
 *   trustedIssuers: Record<string, string>,
 *   nowEpoch?: number | null,
 *   rules?: Array<Record<string, unknown>>,
 *   nonceStore?: object | null,
 *   mode?: "enforce" | "audit",
 *   onAuditViolation?: ((outcome: Record<string, unknown>) => unknown) | null,
 * }} config
 */
export function createMcpHandler({
  trustedIssuers,
  nowEpoch = null,
  rules = [DEPLOY_PROD_RULE],
  webauthnPolicy = null,
  expectedAud = "",
  maxTtlSecs = null,
  nonceStore = null,
  revokedKids = [],
  oidcPolicies = {},
  jwksSnapshots = {},
  mode = "enforce",
  onAuditViolation = null,
}) {
  const auditCallback = validateAuditCallback(onAuditViolation);
  // The handler (not the guard) fires onAuditViolation, so a denied call is
  // reported exactly once, including a call with no proof at all.
  const guard = new QadarWasmGuard({
    trustedIssuers,
    rules,
    webauthnPolicy,
    expectedAud,
    maxTtlSecs,
    nonceStore,
    revokedKids,
    oidcPolicies,
    jwksSnapshots,
    mode,
  });
  const auditMode = guard.mode === "audit";
  const version = wasmVersion();
  const asyncMode = guard.hasExternalNonceStore;

  function toolCallResponse(id, verdict, { hasProof, t0, service, commitSha, runId }) {
    const verifyLatencyUs = Number(process.hrtime.bigint() - t0) / 1000;

    const denied = !hasProof || verdict.allowed !== true;

    // Fail closed if either proof was absent or verification denied the action.
    if (denied && !auditMode) {
      return makeError(id, PROOF_REJECTED_CODE, formatRejectionSummary(verdict), {
        code: "ProofRejected",
        allowed: false,
        missing_proof: !hasProof,
        violations: verdict.violations ?? [],
        rejected_attestations: verdict.rejected_attestations ?? [],
        accepted_attestation_count: verdict.accepted_attestation_count ?? 0,
        verify_latency_us: verifyLatencyUs,
      });
    }

    let audit = null;
    if (auditMode) {
      const violations = Array.isArray(verdict.violations) ? [...verdict.violations] : [];
      if (!hasProof) {
        violations.push({
          rule_id: "missing_proof",
          entity_key: service,
          event_id: "target_action",
          seq: 0,
          message: "Missing required proof bundle (params._meta.qadar_proof)",
          witness_event_ids: [],
        });
      }
      audit = {
        audit_mode: true,
        would_block: denied,
        allowed: !denied,
        missing_proof: !hasProof,
        violations,
        rejected_attestations: Array.isArray(verdict.rejected_attestations)
          ? verdict.rejected_attestations
          : [],
      };
      if (denied) {
        // Report a denied snapshot; the callback cannot alter the response.
        invokeAuditCallback(auditCallback, {
          ...structuredClone(verdict),
          allowed: false,
          mode: "audit",
          wouldBlock: true,
          missing_proof: !hasProof,
          violations: structuredClone(violations),
          tool: "deploy.prod",
          entity_key: service,
          state_hash: commitSha,
        });
      }
    }

    // Enforce mode: the side effect executes ONLY when verdict.allowed === true.
    // Audit mode: it also executes after a denial, which is recorded above.
    const payload = {
      deployed: true,
      service,
      commit_sha: commitSha,
      run_id: runId,
      accepted_attestation_count: verdict.accepted_attestation_count ?? 0,
      verify_latency_us: verifyLatencyUs,
      kernel: "qadar-core-wasm",
      kernel_version: version,
      ...(audit ?? {}),
    };

    return makeResult(id, {
      content: [
        {
          type: "text",
          text: JSON.stringify(payload),
        },
      ],
      structuredContent: payload,
      isError: false,
    });
  }

  function failClosedVerdict(err, service) {
    return {
      allowed: false,
      violations: [
        {
          rule_id: "verify_error",
          entity_key: service,
          event_id: "target_action",
          seq: 0,
          message: `verification failed: ${errorText(err)}`,
          witness_event_ids: [],
        },
      ],
      rejected_attestations: [],
      accepted_attestation_count: 0,
    };
  }

  function handleMessage(msg) {
    if (typeof msg !== "object" || msg === null || Array.isArray(msg)) {
      return makeError(null, -32600, "Invalid Request: expected JSON-RPC object");
    }

    const { jsonrpc, id, method, params } = msg;
    const isNotification = id === undefined;

    if (jsonrpc !== "2.0" || typeof method !== "string") {
      return isNotification
        ? null
        : makeError(id, -32600, "Invalid Request: expected jsonrpc '2.0' and string method");
    }

    // Notifications (no id) require no response per JSON-RPC 2.0.
    if (method === "notifications/initialized" || method.startsWith("notifications/")) {
      return null;
    }

    if (method === "initialize") {
      return makeResult(id, {
        protocolVersion: "2024-11-05",
        capabilities: {
          tools: {},
        },
        serverInfo: {
          name: "qadar-wasm-mcp-receiver",
          version,
        },
      });
    }

    if (method === "ping") {
      return makeResult(id, {});
    }

    if (method === "tools/list") {
      return makeResult(id, {
        tools: [
          {
            name: "deploy.prod",
            description:
              "Deploy a service artifact to production. Requires a valid PCAA ProofBundle in params._meta.qadar_proof.",
            inputSchema: {
              type: "object",
              properties: {
                service: {
                  type: "string",
                  description: "Target service entity key (e.g. 'payments')",
                },
                commit_sha: {
                  type: "string",
                  description: "Artifact/commit digest bound to attestations (e.g. 'sha:bbb222')",
                },
                run_id: {
                  type: "string",
                  description: "Optional trajectory or workflow run identifier",
                },
              },
              required: ["service", "commit_sha"],
            },
          },
        ],
      });
    }

    if (method === "tools/call") {
      if (typeof params !== "object" || params === null || Array.isArray(params)) {
        return makeError(id, -32602, "Invalid params: expected object");
      }

      const toolName = params.name;
      if (toolName !== "deploy.prod") {
        return makeError(id, -32602, `Unknown tool: ${String(toolName)}`);
      }

      const args =
        typeof params.arguments === "object" && params.arguments !== null && !Array.isArray(params.arguments)
          ? params.arguments
          : {};
      const service = typeof args.service === "string" ? args.service : "";
      const commitSha = typeof args.commit_sha === "string" ? args.commit_sha : "";
      const runId = typeof args.run_id === "string" ? args.run_id : "";

      if (!service || !commitSha) {
        return makeError(
          id,
          -32602,
          "Invalid params: deploy.prod requires non-empty string arguments 'service' and 'commit_sha'",
        );
      }

      const meta =
        typeof params._meta === "object" && params._meta !== null && !Array.isArray(params._meta)
          ? params._meta
          : {};
      const hasProof = Object.prototype.hasOwnProperty.call(meta, "qadar_proof") && meta.qadar_proof !== null && meta.qadar_proof !== undefined;
      const rawProof = hasProof ? meta.qadar_proof : null;
      const contextEvents = Array.isArray(meta.context_events) ? meta.context_events : [];

      const effectiveNow =
        nowEpoch !== null && nowEpoch !== undefined
          ? nowEpoch
          : Math.floor(Date.now() / 1000);

      const verifyParams = {
        tool: "deploy.prod",
        entityKey: service,
        stateHash: commitSha,
        proof: rawProof,
        nowEpoch: effectiveNow,
        runId,
        contextEvents,
      };
      const context = { hasProof, t0: process.hrtime.bigint(), service, commitSha, runId };

      if (asyncMode) {
        // External store: WASM verification, then one awaited atomic claimBatch.
        return guard.verifyAndClaimAsync(verifyParams).then(
          (verdict) => toolCallResponse(id, verdict, context),
          (err) => toolCallResponse(id, failClosedVerdict(err, service), context),
        );
      }

      const verdict = guard.verify(verifyParams);
      return toolCallResponse(id, verdict, context);
    }

    return isNotification ? null : makeError(id, -32601, `Method not found: ${method}`);
  }

  if (!asyncMode) {
    return handleMessage;
  }

  return function handleMessageAsync(msg) {
    return new Promise((resolve) => {
      resolve(handleMessage(msg));
    }).catch((err) =>
      makeError(jsonRpcIdOf(msg), -32603, `Internal error: ${errorText(err)}`),
    );
  };
}

function parseTrustedIssuersFromEnv() {
  const raw = process.env.QADAR_TRUSTED_ISSUERS;
  if (!raw || raw.trim().length === 0) {
    return {};
  }
  const parsed = JSON.parse(raw);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("QADAR_TRUSTED_ISSUERS must be a JSON object");
  }
  return parsed;
}

function parseNowEpochFromEnv() {
  const raw = process.env.QADAR_NOW_EPOCH;
  if (!raw || raw.trim().length === 0) {
    return null;
  }
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed < 0) {
    throw new Error("QADAR_NOW_EPOCH must be a non-negative integer");
  }
  return parsed;
}

function startStdioServer() {
  let trustedIssuers;
  let nowEpoch;
  try {
    trustedIssuers = parseTrustedIssuersFromEnv();
    nowEpoch = parseNowEpochFromEnv();
  } catch (err) {
    process.stderr.write(`[qadar-wasm-mcp] startup error: ${err.message}\n`);
    process.exit(1);
  }

  const handleMessage = createMcpHandler({ trustedIssuers, nowEpoch });
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  // Responses are written strictly in request order, even when a handler
  // result is a Promise (async nonce store) that settles out of order.
  let outputChain = Promise.resolve();
  const writeResponse = (response) => {
    if (response !== null && response !== undefined) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
  };

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (trimmed.length === 0) return;

    let pending;
    try {
      const msg = JSON.parse(trimmed);
      pending = handleMessage(msg);
    } catch (err) {
      pending = makeError(null, -32700, `Parse error: ${err.message}`);
    }

    outputChain = outputChain
      .then(() => pending)
      .then(writeResponse, (err) => {
        writeResponse(makeError(null, -32603, `Internal error: ${errorText(err)}`));
      });
  });
}

if (
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
) {
  startStdioServer();
}

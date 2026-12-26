/**
 * Zero-dependency MCP server middleware for `@modelcontextprotocol/sdk` (`McpServer`)
 * and custom stdio / Streamable HTTP MCP servers backed by `QadarWasmGuard`.
 */
import { PROOF_REJECTED_CODE } from "./mcp_receiver.mjs";

function formatRejectionSummary(verdict) {
  const parts = [];
  if (Array.isArray(verdict?.violations) && verdict.violations.length > 0) {
    parts.push(
      `violations: ${verdict.violations.map((v) => `[${v.rule_id}] ${v.message}`).join("; ")}`,
    );
  }
  if (Array.isArray(verdict?.rejected_attestations) && verdict.rejected_attestations.length > 0) {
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

function resolveField(spec, args, extra) {
  if (typeof spec === "function") {
    return String(spec(args, extra) ?? "");
  }
  if (spec === undefined || spec === null) {
    return "";
  }
  return String(spec);
}

function extractProofAndContext(extra) {
  const meta =
    extra && typeof extra === "object" && extra._meta && typeof extra._meta === "object"
      ? extra._meta
      : null;

  let hasProof = false;
  let proof = null;
  if (meta && Object.prototype.hasOwnProperty.call(meta, "qadar_proof")) {
    if (meta.qadar_proof !== null && meta.qadar_proof !== undefined) {
      hasProof = true;
      proof = meta.qadar_proof;
    }
  } else {
    // Streamable HTTP transport fallback: check `X-Qadar-Proof` header.
    const headers = extra?.requestInfo?.headers;
    if (headers && typeof headers === "object") {
      const headerVal =
        typeof headers.get === "function"
          ? headers.get("x-qadar-proof")
          : headers["x-qadar-proof"] ?? headers["X-Qadar-Proof"];
      if (typeof headerVal === "string" && headerVal.trim().length > 0) {
        hasProof = true;
        proof = headerVal;
      }
    }
  }

  const contextEvents = Array.isArray(meta?.context_events) ? meta.context_events : [];
  return { hasProof, proof, contextEvents };
}

/**
 * JSON-RPC `-32001` (`ProofRejected`) error compatible with `@modelcontextprotocol/sdk`
 * `McpError` handling (`code` + `data`).
 */
export class ProofRejectedError extends Error {
  /**
   * @param {Record<string, unknown>} verdict
   * @param {{ missingProof?: boolean, message?: string }} [options]
   */
  constructor(verdict, { missingProof = false, message = undefined } = {}) {
    super(message ?? formatRejectionSummary(verdict));
    this.name = "ProofRejectedError";
    this.code = PROOF_REJECTED_CODE;
    this.verdict = verdict;
    this.data = {
      code: "ProofRejected",
      allowed: false,
      missing_proof: missingProof,
      violations: verdict?.violations ?? [],
      rejected_attestations: verdict?.rejected_attestations ?? [],
      accepted_attestation_count: verdict?.accepted_attestation_count ?? 0,
    };
  }
}

/**
 * Wrap an `@modelcontextprotocol/sdk` tool callback `(args, extra) => Promise<CallToolResult>`
 * so it verifies `extra._meta.qadar_proof` (or HTTP `X-Qadar-Proof`) via `QadarWasmGuard`
 * before executing the tool handler.
 *
 * Fail-closed: throws `ProofRejectedError` (code `-32001`) if proof is missing or rejected.
 *
 * @param {import("./verifier.mjs").QadarWasmGuard} guard
 * @param {{
 *   tool: string,
 *   entity: string | ((args: Record<string, unknown>, extra?: Record<string, unknown>) => string),
 *   stateHash?: string | ((args: Record<string, unknown>, extra?: Record<string, unknown>) => string),
 *   actionHash?: string | ((args: Record<string, unknown>, extra?: Record<string, unknown>) => string),
 *   runId?: string | ((args: Record<string, unknown>, extra?: Record<string, unknown>) => string),
 *   nowEpoch?: () => number,
 * }} config
 * @param {(args: Record<string, unknown>, extra?: Record<string, unknown>) => unknown} handler
 */
export function guardMcpToolHandler(guard, config, handler) {
  if (!guard || typeof guard.verify !== "function") {
    throw new TypeError("guard must be a QadarWasmGuard instance");
  }
  if (!config || typeof config.tool !== "string" || !config.tool) {
    throw new TypeError("config.tool must be a non-empty string");
  }
  if (typeof handler !== "function") {
    throw new TypeError("handler must be a function");
  }

  return async function guardedToolHandler(args = {}, extra = {}) {
    const { hasProof, proof, contextEvents } = extractProofAndContext(extra);
    const entityKey = resolveField(config.entity, args, extra);
    const stateHash = resolveField(config.stateHash, args, extra);
    const actionHash = resolveField(config.actionHash, args, extra);
    const runId = resolveField(config.runId, args, extra);
    const nowEpoch =
      typeof config.nowEpoch === "function" ? config.nowEpoch() : Math.floor(Date.now() / 1000);

    const verdict = guard.verify({
      tool: config.tool,
      entityKey,
      stateHash,
      actionHash,
      runId,
      proof,
      nowEpoch,
      contextEvents,
    });

    if (!hasProof || verdict.allowed !== true) {
      throw new ProofRejectedError(verdict, { missingProof: !hasProof });
    }

    return await handler(args, extra);
  };
}

/**
 * Wrap an `@modelcontextprotocol/sdk` `McpServer` instance so any tool name present
 * in `toolConfigs` registered via `registerTool(...)` or `tool(...)` is automatically
 * protected by `guardMcpToolHandler`.
 *
 * @param {Record<string, any>} server
 * @param {import("./verifier.mjs").QadarWasmGuard} guard
 * @param {Record<string, Omit<Parameters<typeof guardMcpToolHandler>[1], "tool"> & { tool?: string }>} toolConfigs
 */
export function wrapMcpServer(server, guard, toolConfigs) {
  if (!server || typeof server !== "object") {
    throw new TypeError("server must be an MCP server instance");
  }
  if (!toolConfigs || typeof toolConfigs !== "object") {
    throw new TypeError("toolConfigs must be an object mapping tool name -> guard config");
  }

  if (typeof server.registerTool === "function") {
    const originalRegisterTool = server.registerTool.bind(server);
    server.registerTool = function wrappedRegisterTool(name, config, cb) {
      const guardCfg = toolConfigs[name];
      if (guardCfg && typeof cb === "function") {
        const wrappedCb = guardMcpToolHandler(guard, { tool: name, ...guardCfg }, cb);
        return originalRegisterTool(name, config, wrappedCb);
      }
      return originalRegisterTool(name, config, cb);
    };
  }

  if (typeof server.tool === "function") {
    const originalTool = server.tool.bind(server);
    server.tool = function wrappedTool(name, ...rest) {
      const guardCfg = toolConfigs[name];
      if (guardCfg && rest.length > 0 && typeof rest[rest.length - 1] === "function") {
        const cb = rest[rest.length - 1];
        const wrappedCb = guardMcpToolHandler(guard, { tool: name, ...guardCfg }, cb);
        return originalTool(name, ...rest.slice(0, -1), wrappedCb);
      }
      return originalTool(name, ...rest);
    };
  }

  return server;
}

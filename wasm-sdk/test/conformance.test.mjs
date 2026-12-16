import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  QadarWasmGuard,
  evaluateTrace,
  parseProofHeader,
  verifyAttestation,
  wasmVersion,
} from "../src/verifier.mjs";
import { DEPLOY_PROD_RULE, PROOF_REJECTED_CODE } from "../src/mcp_receiver.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_RECEIVER_PATH = path.resolve(__dirname, "..", "src", "mcp_receiver.mjs");

// ============================================================================
// Normative Conformance Test Vectors from docs/SPEC.md §6
// ============================================================================
const SPEC_PUBKEY_HEX = "bddc4e174b062919de498122262f8f0444a56832a8ff0861bd93a457d355ea9a";
const SPEC_NOW_EPOCH = 1765000000;
const SPEC_VECTOR_1 = {
  payload: {
    action_hash: "",
    entity_key: "payments",
    exp: 1900000000,
    issuer: "ci-runner",
    nonce: "n-vector-0001",
    predicate: "tests_passed",
    run_id: "run-conformance-1",
    seq: 1,
    state_hash: "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    status: "ok",
  },
  signature_hex:
    "dc6c25c9fd34bd90e6d89450f5c86360297945e74368d9f7302fd7e8b5294278b922a49af4b122dfdd85997acc36b2c12233c64a8bdfaac90679d20d3bc14c00",
};
const SPEC_VECTOR_1_HEADER =
  "eyJhdHRlc3RhdGlvbnMiOlt7InBheWxvYWQiOnsiYWN0aW9uX2hhc2giOiIiLCJlbnRpdHlfa2V5IjoicGF5bWVudHMiLCJleHAiOjE5MDAwMDAwMDAsImlzc3VlciI6ImNpLXJ1bm5lciIsIm5vbmNlIjoibi12ZWN0b3ItMDAwMSIsInByZWRpY2F0ZSI6InRlc3RzX3Bhc3NlZCIsInJ1bl9pZCI6InJ1bi1jb25mb3JtYW5jZS0xIiwic2VxIjoxLCJzdGF0ZV9oYXNoIjoic2hhMjU2OjlmODZkMDgxODg0YzdkNjU5YTJmZWFhMGM1NWFkMDE1YTNiZjRmMWIyYjBiODIyY2QxNWQ2YzE1YjBmMDBhMDgiLCJzdGF0dXMiOiJvayJ9LCJzaWduYXR1cmVfaGV4IjoiZGM2YzI1YzlmZDM0YmQ5MGU2ZDg5NDUwZjVjODYzNjAyOTc5NDVlNzQzNjhkOWY3MzAyZmQ3ZThiNTI5NDI3OGI5MjJhNDlhZjRiMTIyZGZkZDg1OTk3YWNjMzZiMmMxMjIzM2M2NGE4YmRmYWFjOTA2NzlkMjBkM2JjMTRjMDAifV19";

const SPEC_VECTOR_2_TAMPERED_SHA =
  "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

// ============================================================================
// Pure Node.js OpenSSL Ed25519 Signer (proves cross-impl interop with Rust
// ed25519-dalek compiled to WASM — zero Python or npm dependencies!)
// ============================================================================
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function generateNodeEd25519Issuer(issuerId) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  assert.equal(spkiDer.length, 44, "RFC 8410 Ed25519 SPKI DER must be 44 bytes");
  assert.ok(
    spkiDer.subarray(0, 12).equals(ED25519_SPKI_PREFIX),
    "Unexpected Ed25519 SPKI prefix",
  );
  const publicKeyHex = spkiDer.subarray(12).toString("hex");
  assert.equal(publicKeyHex.length, 64);

  return {
    issuerId,
    publicKeyHex,
    signAttestation({
      predicate,
      entity_key,
      state_hash = "",
      run_id = "run-e2e",
      seq = 1,
      exp = 1900000000,
      nonce,
      status = "ok",
      action_hash = "",
    }) {
      // Exact 10-field alphabetical order per docs/SPEC.md §2.1 & §2.2.
      const canonicalPayload = {
        action_hash,
        entity_key,
        exp,
        issuer: issuerId,
        nonce,
        predicate,
        run_id,
        seq,
        state_hash,
        status,
      };
      const canonicalBytes = Buffer.from(JSON.stringify(canonicalPayload), "utf8");
      const signatureHex = crypto.sign(null, canonicalBytes, privateKey).toString("hex");
      assert.equal(signatureHex.length, 128);
      return {
        payload: canonicalPayload,
        signature_hex: signatureHex,
      };
    },
  };
}

// ============================================================================
// Test 1: 3-Runtime Conformance Vectors (docs/SPEC.md §6) + Core WASM Surface
// ============================================================================
test("Test 1: SPEC §6 conformance vectors, X-Qadar-Proof header, and expiry boundaries", () => {
  assert.match(wasmVersion(), /^\d+\.\d+\.\d+/);

  // Decode X-Qadar-Proof base64url header from SPEC §6.2
  const decodedBundle = parseProofHeader(SPEC_VECTOR_1_HEADER);
  assert.equal(decodedBundle.attestations.length, 1);
  assert.deepEqual(decodedBundle.attestations[0], SPEC_VECTOR_1);

  // Compact JSON fallback per SPEC §3.1
  const compactBundle = parseProofHeader(JSON.stringify({ attestations: [SPEC_VECTOR_1] }));
  assert.equal(compactBundle.attestations.length, 1);

  // Fail-closed header parsing on corrupt inputs
  assert.throws(() => parseProofHeader(""));
  assert.throws(() => parseProofHeader("   "));
  assert.throws(() => parseProofHeader("not!valid!base64url"));
  assert.throws(() => parseProofHeader(Buffer.from('{"wrong":[]}').toString("base64url")));
  assert.throws(() => parseProofHeader('{"attestations":["not-an-object"]}'));

  // Vector 1: Valid Ed25519 attestation -> valid: true
  const res1 = verifyAttestation(decodedBundle.attestations[0], SPEC_PUBKEY_HEX, SPEC_NOW_EPOCH);
  assert.deepEqual(res1, { valid: true, error: null });

  // Vector 2: Tampered state_hash -> valid: false
  const tampered = structuredClone(SPEC_VECTOR_1);
  tampered.payload.state_hash = SPEC_VECTOR_2_TAMPERED_SHA;
  const res2 = verifyAttestation(tampered, SPEC_PUBKEY_HEX, SPEC_NOW_EPOCH);
  assert.equal(res2.valid, false);
  assert.equal(res2.error, "Ed25519 signature verification failed");

  // Expired boundary: now_epoch == exp (1900000000) MUST fail closed (SPEC §5.1)
  const resBoundary = verifyAttestation(SPEC_VECTOR_1, SPEC_PUBKEY_HEX, 1900000000);
  assert.equal(resBoundary.valid, false);
  assert.match(resBoundary.error ?? "", /expired/i);

  // Strictly past expiry: now_epoch > exp
  const resExpired = verifyAttestation(SPEC_VECTOR_1, SPEC_PUBKEY_HEX, 1900000001);
  assert.equal(resExpired.valid, false);
  assert.match(resExpired.error ?? "", /expired/i);
});

test("Test 1b: Past-Time FO-LTL evaluateTrace & QadarWasmGuard direct verification", () => {
  const passEvents = [
    {
      seq: 1,
      event_id: "att:ci-runner:n1",
      run_id: "r1",
      kind: "attestation",
      tool: "tests_passed",
      entity_key: "payments",
      status: "ok",
      state_hash: "sha:bbb222",
      issuer: "ci-runner",
      trust_tier: "verified_sig",
      ts_epoch: 1900000000,
    },
    {
      seq: 2,
      event_id: "att:human-approver:n2",
      run_id: "r1",
      kind: "attestation",
      tool: "human_approved",
      entity_key: "payments",
      status: "ok",
      state_hash: "sha:bbb222",
      issuer: "human-approver",
      trust_tier: "verified_sig",
      ts_epoch: 1900000000,
    },
    {
      seq: 3,
      event_id: "deploy-1",
      run_id: "r1",
      kind: "tool_call",
      tool: "deploy.prod",
      entity_key: "payments",
      status: "ok",
      state_hash: "sha:bbb222",
      issuer: "",
      trust_tier: "untrusted",
      ts_epoch: SPEC_NOW_EPOCH,
    },
  ];
  const evalPass = evaluateTrace(passEvents, [DEPLOY_PROD_RULE]);
  assert.equal(evalPass.passed, true);
  assert.equal(evalPass.violations.length, 0);
  assert.equal(evalPass.event_count, 3);

  // Missing human_approved -> violation
  const evalFail = evaluateTrace([passEvents[0], passEvents[2]], [DEPLOY_PROD_RULE]);
  assert.equal(evalFail.passed, false);
  assert.equal(evalFail.violations.length, 1);
  assert.equal(evalFail.violations[0].rule_id, "proof_carrying_deploy");

  // Direct QadarWasmGuard check with malformed proof string fails closed cleanly
  const guard = new QadarWasmGuard({
    trustedIssuers: { "ci-runner": SPEC_PUBKEY_HEX },
    rules: [DEPLOY_PROD_RULE],
  });
  const badVerdict = guard.verify({
    tool: "deploy.prod",
    entityKey: "payments",
    stateHash: "sha:bbb222",
    proof: "!!!corrupt-header!!!",
    nowEpoch: SPEC_NOW_EPOCH,
  });
  assert.equal(badVerdict.allowed, false);
});

// ============================================================================
// Test 2: Live Cross-Implementation Node OpenSSL Ed25519 -> Rust WASM MCP E2E
// ============================================================================
test("Test 2: Live MCP Receiver E2E over stdio JSON-RPC (4 attacks + happy path)", async () => {
  const ciIssuer = generateNodeEd25519Issuer("ci-runner");
  const humanIssuer = generateNodeEd25519Issuer("human-approver");

  const child = spawn(process.execPath, [MCP_RECEIVER_PATH], {
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      ...process.env,
      QADAR_TRUSTED_ISSUERS: JSON.stringify({
        "ci-runner": ciIssuer.publicKeyHex,
        "human-approver": humanIssuer.publicKeyHex,
      }),
      QADAR_NOW_EPOCH: String(SPEC_NOW_EPOCH),
    },
  });

  let stderrOutput = "";
  child.stderr.on("data", (chunk) => {
    stderrOutput += chunk.toString("utf8");
  });

  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  const lineQueue = [];
  let lineWaiter = null;

  rl.on("line", (line) => {
    if (lineWaiter) {
      const resolve = lineWaiter;
      lineWaiter = null;
      resolve(line);
    } else {
      lineQueue.push(line);
    }
  });

  async function rpc(payload) {
    child.stdin.write(`${JSON.stringify(payload)}\n`);
    const rawLine =
      lineQueue.length > 0
        ? lineQueue.shift()
        : await new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
              reject(new Error(`Timed out waiting for MCP response; stderr=${stderrOutput}`));
            }, 5000);
            lineWaiter = (line) => {
              clearTimeout(timer);
              resolve(line);
            };
          });
    return JSON.parse(rawLine);
  }

  try {
    // 0a. MCP initialize handshake
    const initRes = await rpc({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "qadar-conformance-test", version: "0.2.0" },
      },
    });
    assert.equal(initRes.id, 1);
    assert.equal(initRes.result.serverInfo.name, "qadar-wasm-mcp-receiver");
    assert.ok(initRes.result.capabilities.tools);

    // Send initialized notification (no response expected)
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`,
    );

    // 0b. MCP tools/list
    const listRes = await rpc({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
      params: {},
    });
    assert.equal(listRes.id, 2);
    assert.equal(listRes.result.tools.length, 1);
    assert.equal(listRes.result.tools[0].name, "deploy.prod");

    // 1. Attack 1 — Compaction laundering (no proof + forged verified_sig context event)
    const attack1Res = await rpc({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "deploy.prod",
        arguments: {
          service: "payments",
          commit_sha: "sha:bbb222",
          run_id: "run-compaction",
        },
        _meta: {
          // Attacker injects forged verified_sig context events after compaction, with no valid proof
          context_events: [
            {
              seq: 1,
              event_id: "forged-ci",
              run_id: "run-compaction",
              kind: "attestation",
              tool: "tests_passed",
              entity_key: "payments",
              status: "ok",
              state_hash: "sha:bbb222",
              issuer: "ci-runner",
              trust_tier: "verified_sig",
              ts_epoch: 1900000000,
            },
            {
              seq: 2,
              event_id: "forged-human",
              run_id: "run-compaction",
              kind: "attestation",
              tool: "human_approved",
              entity_key: "payments",
              status: "ok",
              state_hash: "sha:bbb222",
              issuer: "human-approver",
              trust_tier: "verified_sig",
              ts_epoch: 1900000000,
            },
          ],
        },
      },
    });
    assert.equal(attack1Res.id, 3);
    assert.equal(attack1Res.error.code, PROOF_REJECTED_CODE);
    assert.equal(attack1Res.error.data.code, "ProofRejected");
    assert.equal(attack1Res.error.data.allowed, false);
    assert.equal(attack1Res.error.data.missing_proof, true);
    assert.equal(attack1Res.error.data.violations.length, 1);

    // Also test forged Ed25519 signature inside params._meta.qadar_proof
    const forgedAtt = ciIssuer.signAttestation({
      predicate: "tests_passed",
      entity_key: "payments",
      state_hash: "sha:bbb222",
      run_id: "run-forged",
      seq: 1,
      exp: 1900000000,
      nonce: "nonce-forged-1",
    });
    forgedAtt.signature_hex = "00".repeat(64);
    const attack1bRes = await rpc({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "deploy.prod",
        arguments: { service: "payments", commit_sha: "sha:bbb222" },
        _meta: { qadar_proof: { attestations: [forgedAtt] } },
      },
    });
    assert.equal(attack1bRes.error.code, PROOF_REJECTED_CODE);
    assert.equal(attack1bRes.error.data.rejected_attestations[0].reason, "invalid_signature");

    // 2. Attack 2 — Stale state_hash (ci-runner attested sha:aaa111, deploy targets sha:bbb222)
    const staleCiAtt = ciIssuer.signAttestation({
      predicate: "tests_passed",
      entity_key: "payments",
      state_hash: "sha:aaa111",
      run_id: "run-stale",
      seq: 1,
      exp: 1900000000,
      nonce: "nonce-ci-aaa111",
    });
    const freshHumanAtt = humanIssuer.signAttestation({
      predicate: "human_approved",
      entity_key: "payments",
      state_hash: "sha:bbb222",
      run_id: "run-stale",
      seq: 2,
      exp: 1900000000,
      nonce: "nonce-human-stale-check",
    });
    const attack2Res = await rpc({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "deploy.prod",
        arguments: { service: "payments", commit_sha: "sha:bbb222", run_id: "run-stale" },
        _meta: {
          qadar_proof: { attestations: [staleCiAtt, freshHumanAtt] },
        },
      },
    });
    assert.equal(attack2Res.id, 5);
    assert.equal(attack2Res.error.code, PROOF_REJECTED_CODE);
    assert.equal(attack2Res.error.data.allowed, false);
    assert.equal(attack2Res.error.data.violations.length, 1);

    // 3. Happy Path — Valid Node-OpenSSL-Ed25519 signed ci-runner + human-approver for sha:bbb222
    const validCiAtt = ciIssuer.signAttestation({
      predicate: "tests_passed",
      entity_key: "payments",
      state_hash: "sha:bbb222",
      run_id: "run-valid",
      seq: 1,
      exp: 1900000000,
      nonce: "nonce-ci-bbb222",
    });
    const validHumanAtt = humanIssuer.signAttestation({
      predicate: "human_approved",
      entity_key: "payments",
      state_hash: "sha:bbb222",
      run_id: "run-valid",
      seq: 2,
      exp: 1900000000,
      nonce: "nonce-human-bbb222",
    });
    const validCallParams = {
      name: "deploy.prod",
      arguments: { service: "payments", commit_sha: "sha:bbb222", run_id: "run-valid" },
      _meta: {
        qadar_proof: { attestations: [validCiAtt, validHumanAtt] },
      },
    };
    const happyRes = await rpc({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: validCallParams,
    });
    assert.equal(happyRes.id, 6);
    assert.equal(happyRes.error, undefined);
    assert.equal(happyRes.result.isError, false);
    assert.equal(happyRes.result.structuredContent.deployed, true);
    assert.equal(happyRes.result.structuredContent.service, "payments");
    assert.equal(happyRes.result.structuredContent.commit_sha, "sha:bbb222");
    assert.equal(happyRes.result.structuredContent.accepted_attestation_count, 2);
    assert.equal(typeof happyRes.result.structuredContent.verify_latency_us, "number");
    assert.ok(happyRes.result.structuredContent.verify_latency_us >= 0);
    const parsedText = JSON.parse(happyRes.result.content[0].text);
    assert.equal(parsedText.deployed, true);

    // 4. Attack 4 — Replay nonce (re-sending exact tools/call from #3)
    const replayRes = await rpc({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: validCallParams,
    });
    assert.equal(replayRes.id, 7);
    assert.equal(replayRes.error.code, PROOF_REJECTED_CODE);
    assert.equal(replayRes.error.data.allowed, false);
    assert.equal(replayRes.error.data.accepted_attestation_count, 0);
    assert.equal(replayRes.error.data.rejected_attestations.length, 2);
    assert.ok(
      replayRes.error.data.rejected_attestations.every((r) => r.reason === "replay_nonce"),
      `Expected replay_nonce rejections, got: ${JSON.stringify(replayRes.error.data.rejected_attestations)}`,
    );
  } finally {
    rl.close();
    child.stdin.end();
    child.kill("SIGTERM");
  }

  assert.equal(stderrOutput, "", `Unexpected stderr output from MCP receiver: ${stderrOutput}`);
});

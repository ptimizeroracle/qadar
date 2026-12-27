import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  QadarWasmGuard,
  computeActionHash,
  evaluateTrace,
  parseProofHeader,
  verifyAttestation,
  verifyOidcJwt,
  verifyReceipt,
  verifySignedKeySet,
  verifyWebAuthn,
  wasmVersion,
} from "../src/verifier.mjs";
import {
  ProofRejectedError,
  guardMcpToolHandler,
  wrapMcpServer,
} from "../src/mcp_middleware.mjs";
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
    privateKey,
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
      aud = "",
      kid = "",
    }) {
      // Exact alphabetical order per docs/SPEC.md §2.1 & §2.2 (aud omitted when empty).
      const canonicalPayload = {
        action_hash,
        ...(aud ? { aud } : {}),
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
        ...(kid ? { kid } : {}),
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

// ============================================================================
// Test 3: W3C WebAuthn Level 3 (§7.2) + Ed25519 Weak-Key Guard in Rust WASM
// ============================================================================
function generateNodeP256Keypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  assert.equal(spkiDer.length, 91, "Uncompressed P-256 SPKI DER must be 91 bytes");
  const sec1Hex = spkiDer.subarray(26).toString("hex");
  assert.equal(sec1Hex.length, 130);
  assert.ok(sec1Hex.startsWith("04"));
  return { privateKey, sec1Hex };
}

function signNodeWebAuthnAssertion({
  privateKey,
  rpId,
  clientDataJSON,
  flags = 0x05,
  signCount = 1,
  trailingHex = "",
  forceHighS = false,
}) {
  const rpIdHash = crypto.createHash("sha256").update(rpId, "utf8").digest();
  const sc = Buffer.alloc(4);
  sc.writeUInt32BE(signCount, 0);
  const trailing = trailingHex ? Buffer.from(trailingHex, "hex") : Buffer.alloc(0);
  const authData = Buffer.concat([rpIdHash, Buffer.from([flags]), sc, trailing]);
  const cdHash = crypto.createHash("sha256").update(clientDataJSON, "utf8").digest();
  const signedData = Buffer.concat([authData, cdHash]);
  let sig = crypto.sign("sha256", signedData, privateKey);

  if (forceHighS) {
    // Convert DER -> ieee-p1363 raw (r||s), negate s mod n if needed so s > n/2, re-encode DER.
    const raw = crypto.sign("sha256", signedData, { key: privateKey, dsaEncoding: "ieee-p1363" });
    const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
    const halfN = n >> 1n;
    const rBytes = raw.subarray(0, 32);
    let sVal = BigInt(`0x${raw.subarray(32, 64).toString("hex")}`);
    if (sVal <= halfN) {
      sVal = n - sVal;
    }
    const sHex = sVal.toString(16).padStart(64, "0");
    const sBytes = Buffer.from(sHex, "hex");
    const encInt = (buf) => {
      let i = 0;
      while (i < buf.length - 1 && buf[i] === 0) i += 1;
      let trimmed = buf.subarray(i);
      if (trimmed[0] & 0x80) {
        trimmed = Buffer.concat([Buffer.from([0x00]), trimmed]);
      }
      return Buffer.concat([Buffer.from([0x02, trimmed.length]), trimmed]);
    };
    const body = Buffer.concat([encInt(rBytes), encInt(sBytes)]);
    sig = Buffer.concat([Buffer.from([0x30, body.length]), body]);
  }

  return {
    authenticator_data_hex: authData.toString("hex"),
    client_data_json: clientDataJSON,
    signature_hex: sig.toString("hex"),
  };
}

test("Test 3: WebAuthn Level 3 (§7.2) hardening, high-S compatibility, and Ed25519 weak-key guard in WASM", () => {
  const { privateKey, sec1Hex } = generateNodeP256Keypair();
  const challenge = crypto.createHash("sha256").update("wasm-webauthn-payload").digest("base64url");
  const policy = {
    expected_rp_id: "crab.example",
    expected_origins: ["https://crab.example"],
  };

  // 1. Valid DER assertion with non-canonical whitespace & unknown extension key.
  const rawCd = `{"type" : "webauthn.get", "challenge" : "${challenge}", "origin" : "https://crab.example", "other_keys_can_be_added_here": {"ext": true}}`;
  const good = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "crab.example",
    clientDataJSON: rawCd,
    flags: 0x05,
    signCount: 1,
  });
  assert.deepEqual(verifyWebAuthn(good, sec1Hex, challenge, policy), { valid: true, error: null });

  // 2. Valid high-S DER signature accepted (p256 NORMALIZE_S = false).
  const highS = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "crab.example",
    clientDataJSON: rawCd,
    flags: 0x05,
    signCount: 2,
    forceHighS: true,
  });
  assert.deepEqual(verifyWebAuthn(highS, sec1Hex, challenge, policy), { valid: true, error: null });

  // 3. Negative vectors: rpIdHash, wrong port :9443, wrong scheme, subdomain spoof,
  //    crossOrigin: true, unexpected topOrigin, duplicate JSON keys, flags=0x00, BS&&!BE,
  //    signCount (stored=5/received=0 rejected, 0/0 accepted), 1-bit signature flip.
  const badRpId = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "evil.example",
    clientDataJSON: rawCd,
  });
  assert.equal(verifyWebAuthn(badRpId, sec1Hex, challenge, policy).valid, false);

  const badPort = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "crab.example",
    clientDataJSON: JSON.stringify({
      type: "webauthn.get",
      challenge,
      origin: "https://crab.example:9443",
    }),
  });
  assert.equal(verifyWebAuthn(badPort, sec1Hex, challenge, policy).valid, false);

  const badScheme = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "crab.example",
    clientDataJSON: JSON.stringify({
      type: "webauthn.get",
      challenge,
      origin: "http://crab.example",
    }),
  });
  assert.equal(verifyWebAuthn(badScheme, sec1Hex, challenge, policy).valid, false);

  const subPolicy = { ...policy, allow_subdomains: true };
  const spoofSub = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "crab.example",
    clientDataJSON: JSON.stringify({
      type: "webauthn.get",
      challenge,
      origin: "https://hermit-crab.example",
    }),
  });
  assert.equal(verifyWebAuthn(spoofSub, sec1Hex, challenge, subPolicy).valid, false);

  const goodSub = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "crab.example",
    clientDataJSON: JSON.stringify({
      type: "webauthn.get",
      challenge,
      origin: "https://app.crab.example",
    }),
  });
  assert.deepEqual(verifyWebAuthn(goodSub, sec1Hex, challenge, subPolicy), {
    valid: true,
    error: null,
  });

  const crossOrigin = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "crab.example",
    clientDataJSON: JSON.stringify({
      type: "webauthn.get",
      challenge,
      origin: "https://crab.example",
      crossOrigin: true,
      topOrigin: "https://embedder.example",
    }),
  });
  assert.equal(verifyWebAuthn(crossOrigin, sec1Hex, challenge, policy).valid, false);

  const dupKey = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "crab.example",
    clientDataJSON: `{"type":"webauthn.get","challenge":"bad","challenge":"${challenge}","origin":"https://crab.example"}`,
  });
  assert.equal(verifyWebAuthn(dupKey, sec1Hex, challenge, policy).valid, false);

  const noFlags = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "crab.example",
    clientDataJSON: rawCd,
    flags: 0x00,
  });
  assert.equal(verifyWebAuthn(noFlags, sec1Hex, challenge, policy).valid, false);

  const bsNoBe = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "crab.example",
    clientDataJSON: rawCd,
    flags: 0x15,
  });
  assert.equal(verifyWebAuthn(bsNoBe, sec1Hex, challenge, policy).valid, false);

  const sc0 = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "crab.example",
    clientDataJSON: rawCd,
    signCount: 0,
  });
  assert.deepEqual(
    verifyWebAuthn(sc0, sec1Hex, challenge, { ...policy, stored_sign_count: 0 }),
    { valid: true, error: null },
  );
  assert.equal(
    verifyWebAuthn(sc0, sec1Hex, challenge, { ...policy, stored_sign_count: 5 }).valid,
    false,
  );

  const flipped = structuredClone(good);
  const sigBuf = Buffer.from(flipped.signature_hex, "hex");
  sigBuf[sigBuf.length - 1] ^= 0x01;
  flipped.signature_hex = sigBuf.toString("hex");
  assert.equal(verifyWebAuthn(flipped, sec1Hex, challenge, policy).valid, false);

  // Forged signature + regressing signCount MUST fail on signature (step 20 before step 21).
  const forgedSc0 = structuredClone(sc0);
  const sc0SigBuf = Buffer.from(forgedSc0.signature_hex, "hex");
  sc0SigBuf[sc0SigBuf.length - 1] ^= 0x01;
  forgedSc0.signature_hex = sc0SigBuf.toString("hex");
  const forgedSc0Res = verifyWebAuthn(forgedSc0, sec1Hex, challenge, {
    ...policy,
    stored_sign_count: 5,
  });
  assert.equal(forgedSc0Res.valid, false);
  assert.doesNotMatch(forgedSc0Res.error ?? "", /signCount/i);
  assert.match(forgedSc0Res.error ?? "", /signature/i);

  // Unknown camelCase policy fields MUST fail closed via #[serde(deny_unknown_fields)].
  const unknownFieldRes = verifyWebAuthn(good, sec1Hex, challenge, {
    ...policy,
    storedSignCount: 5,
  });
  assert.equal(unknownFieldRes.valid, false);
  assert.match(unknownFieldRes.error ?? "", /unknown field/i);

  // Providing both expected_origin and expected_origins merges cleanly and succeeds.
  const mergedOriginRes = verifyWebAuthn(good, sec1Hex, challenge, {
    expected_rp_id: "crab.example",
    expected_origin: "https://other.example",
    expected_origins: ["https://crab.example"],
  });
  assert.deepEqual(mergedOriginRes, { valid: true, error: null });

  // 4. QadarWasmGuard + verifyAttestation fail closed when webauthnPolicy is omitted,
  //    and accept when configured.
  const ciIssuer = generateNodeEd25519Issuer("ci-runner");
  const ciAtt = ciIssuer.signAttestation({
    predicate: "tests_passed",
    entity_key: "payments",
    state_hash: "sha:hw123",
    run_id: "run-hw",
    seq: 1,
    exp: 1900000000,
    nonce: "ci-hw-1",
  });
  const humanPayload = {
    action_hash: "",
    entity_key: "payments",
    exp: 1900000000,
    issuer: "human-approver",
    nonce: "hu-hw-1",
    predicate: "human_approved",
    run_id: "run-hw",
    seq: 2,
    state_hash: "sha:hw123",
    status: "ok",
  };
  const payloadChallenge = crypto
    .createHash("sha256")
    .update(Buffer.from(JSON.stringify(humanPayload), "utf8"))
    .digest("base64url");
  const hwAssertion = signNodeWebAuthnAssertion({
    privateKey,
    rpId: "crab.example",
    clientDataJSON: JSON.stringify({
      type: "webauthn.get",
      challenge: payloadChallenge,
      origin: "https://crab.example",
      crossOrigin: false,
    }),
    flags: 0x05,
    signCount: 1,
  });
  const hwEnvelope = {
    payload: humanPayload,
    signature_hex: "",
    alg: "webauthn-es256",
    kid: "yubikey-1",
    webauthn: hwAssertion,
  };

  assert.equal(verifyAttestation(hwEnvelope, sec1Hex, SPEC_NOW_EPOCH).valid, false);
  assert.deepEqual(verifyAttestation(hwEnvelope, sec1Hex, SPEC_NOW_EPOCH, policy), {
    valid: true,
    error: null,
  });

  const guardNoPolicy = new QadarWasmGuard({
    trustedIssuers: {
      "ci-runner": ciIssuer.publicKeyHex,
      "human-approver#yubikey-1": sec1Hex,
    },
    rules: [DEPLOY_PROD_RULE],
  });
  const deniedNoPolicy = guardNoPolicy.verify({
    tool: "deploy.prod",
    entityKey: "payments",
    stateHash: "sha:hw123",
    proof: { attestations: [ciAtt, hwEnvelope] },
    nowEpoch: SPEC_NOW_EPOCH,
  });
  assert.equal(deniedNoPolicy.allowed, false);
  assert.equal(deniedNoPolicy.rejected_attestations.length, 1);

  const guardWithPolicy = new QadarWasmGuard({
    trustedIssuers: {
      "ci-runner": ciIssuer.publicKeyHex,
      "human-approver#yubikey-1": sec1Hex,
    },
    rules: [DEPLOY_PROD_RULE],
    webauthnPolicy: policy,
  });
  const allowedWithPolicy = guardWithPolicy.verify({
    tool: "deploy.prod",
    entityKey: "payments",
    stateHash: "sha:hw123",
    proof: { attestations: [ciAtt, hwEnvelope] },
    nowEpoch: SPEC_NOW_EPOCH,
  });
  assert.equal(allowedWithPolicy.allowed, true);
  assert.equal(allowedWithPolicy.accepted_attestation_count, 2);

  // 5. Weak Ed25519 small-order public keys rejected in verifyAttestation & verifyReceipt.
  const dummyReceipt = {
    payload: {
      action_hash: "a".repeat(64),
      allowed: true,
      entity_key: "payments",
      executed_at: SPEC_NOW_EPOCH,
      proof_bundle_hash: "b".repeat(64),
      receipt_nonce: "rn-1",
      receiver_id: "srv-1",
      state_hash: "sha:hw123",
      tool: "deploy.prod",
      verdict_hash: "c".repeat(64),
    },
    signature_hex: "00".repeat(64),
  };
  for (const weakPk of [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  ]) {
    const attWeak = verifyAttestation(SPEC_VECTOR_1, weakPk, SPEC_NOW_EPOCH);
    assert.equal(attWeak.valid, false);
    assert.match(attWeak.error ?? "", /weak/i);

    const rcptWeak = verifyReceipt(dummyReceipt, weakPk);
    assert.equal(rcptWeak.valid, false);
    assert.match(rcptWeak.error ?? "", /weak/i);
  }
});

// ============================================================================
// Test 4: PCAA v0.2 (expectedAud, match_action_hash, maxTtlSecs, nonceStore)
// ============================================================================
test("Test 4: PCAA v0.2 audience binding, match_action_hash, maxTtlSecs, and shared nonceStore in WASM", () => {
  const humanIssuer = generateNodeEd25519Issuer("human-approver");
  const refundRule = {
    rule_id: "proof_carrying_refund",
    description: "billing.refund requires human_approved bound to exact action_hash",
    trigger: { tool: "billing.refund" },
    require: {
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
    match_state_hash: false,
    match_action_hash: true,
  };

  // Shared external nonce store adapter (simulating Redis / Postgres / Durable Objects).
  const backing = new Map();
  let containsCalls = 0;
  const sharedStore = {
    contains(issuer, nonce, nowEpoch) {
      containsCalls += 1;
      const exp = backing.get(`${issuer}\0${nonce}`);
      return exp !== undefined && exp > nowEpoch;
    },
    recordBatch(entries, _nowEpoch) {
      const seen = new Set();
      for (const [issuer, nonce] of entries) {
        const k = `${issuer}\0${nonce}`;
        if (backing.has(k) || seen.has(k)) {
          return { ok: false, conflict: [issuer, nonce] };
        }
        seen.add(k);
      }
      for (const [issuer, nonce, exp] of entries) {
        backing.set(`${issuer}\0${nonce}`, exp);
      }
      return { ok: true, conflict: null };
    },
  };

  const guardA = new QadarWasmGuard({
    trustedIssuers: { "human-approver": humanIssuer.publicKeyHex },
    rules: [refundRule],
    expectedAud: "https://billing.prod",
    maxTtlSecs: 300,
    nonceStore: sharedStore,
  });
  const guardB = new QadarWasmGuard({
    trustedIssuers: { "human-approver": humanIssuer.publicKeyHex },
    rules: [refundRule],
    expectedAud: "https://billing.prod",
    maxTtlSecs: 300,
    nonceStore: sharedStore,
  });

  const hash5 = "sha256:refund5usd";
  const hash50k = "sha256:refund50000usd";

  // 1. Cross-environment staging -> prod replay blocked (audience_mismatch).
  const stagingAtt = humanIssuer.signAttestation({
    predicate: "human_approved",
    entity_key: "ORD-99",
    action_hash: hash5,
    aud: "https://billing.staging",
    exp: SPEC_NOW_EPOCH + 120,
    nonce: "n-staging",
  });
  const resStaging = guardA.verify({
    tool: "billing.refund",
    entityKey: "ORD-99",
    actionHash: hash5,
    proof: [stagingAtt],
    nowEpoch: SPEC_NOW_EPOCH,
  });
  assert.equal(resStaging.allowed, false);
  assert.equal(resStaging.rejected_attestations[0].reason, "audience_mismatch");

  // 2. Wildcard action_hash="" rejected by match_action_hash=true.
  const wildAtt = humanIssuer.signAttestation({
    predicate: "human_approved",
    entity_key: "ORD-99",
    action_hash: "",
    aud: "https://billing.prod",
    exp: SPEC_NOW_EPOCH + 120,
    nonce: "n-wild",
  });
  const resWild = guardA.verify({
    tool: "billing.refund",
    entityKey: "ORD-99",
    actionHash: hash50k,
    proof: [wildAtt],
    nowEpoch: SPEC_NOW_EPOCH,
  });
  assert.equal(resWild.allowed, false);
  assert.equal(resWild.violations.length, 1);

  // 3. Excessive TTL rejected (ttl_exceeded).
  const longTtlAtt = humanIssuer.signAttestation({
    predicate: "human_approved",
    entity_key: "ORD-99",
    action_hash: hash5,
    aud: "https://billing.prod",
    exp: SPEC_NOW_EPOCH + 301,
    nonce: "n-long",
  });
  const resLong = guardA.verify({
    tool: "billing.refund",
    entityKey: "ORD-99",
    actionHash: hash5,
    proof: [longTtlAtt],
    nowEpoch: SPEC_NOW_EPOCH,
  });
  assert.equal(resLong.allowed, false);
  assert.equal(resLong.rejected_attestations[0].reason, "ttl_exceeded");

  // 4. Valid bound approval accepted on guardA; replaying on guardB blocked via sharedStore!
  const validAtt = humanIssuer.signAttestation({
    predicate: "human_approved",
    entity_key: "ORD-99",
    action_hash: hash5,
    aud: "https://billing.prod",
    exp: SPEC_NOW_EPOCH + 300,
    nonce: "n-valid-5",
  });
  const resOk = guardA.verify({
    tool: "billing.refund",
    entityKey: "ORD-99",
    actionHash: hash5,
    proof: [validAtt],
    nowEpoch: SPEC_NOW_EPOCH,
  });
  assert.equal(resOk.allowed, true);
  assert.ok(containsCalls >= 1);

  const resReplay = guardB.verify({
    tool: "billing.refund",
    entityKey: "ORD-99",
    actionHash: hash5,
    proof: [validAtt],
    nowEpoch: SPEC_NOW_EPOCH,
  });
  assert.equal(resReplay.allowed, false);
  assert.equal(resReplay.rejected_attestations[0].reason, "replay_nonce");
});

// ============================================================================
// Test 5: MCP Middleware (wrapMcpServer / guardMcpToolHandler / computeActionHash)
// ============================================================================
test("Test 5: @modelcontextprotocol/sdk middleware, Streamable HTTP header, and computeActionHash", async () => {
  // Deterministic nested sorted-key hash parity.
  const h1 = computeActionHash({ order_id: "ORD-99", meta: { z: 1, a: 2 }, amount_cents: 500 });
  const h2 = computeActionHash({ amount_cents: 500, meta: { a: 2, z: 1 }, order_id: "ORD-99" });
  assert.equal(h1, h2);
  assert.match(h1, /^sha256:[0-9a-f]{64}$/);
  // Exact SHA-256 of '{"amount_cents":500,"order_id":"ORD-99"}'
  assert.equal(
    computeActionHash({ order_id: "ORD-99", amount_cents: 500 }),
    "sha256:" +
      crypto
        .createHash("sha256")
        .update('{"amount_cents":500,"order_id":"ORD-99"}', "utf8")
        .digest("hex"),
  );

  const humanIssuer = generateNodeEd25519Issuer("human-approver");
  const refundRule = {
    rule_id: "proof_carrying_refund",
    description: "billing.refund requires human_approved bound to exact action_hash",
    trigger: { tool: "billing.refund" },
    require: {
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
    match_state_hash: false,
    match_action_hash: true,
  };

  const guard = new QadarWasmGuard({
    trustedIssuers: { "human-approver": humanIssuer.publicKeyHex },
    rules: [refundRule],
    expectedAud: "https://billing.prod",
    maxTtlSecs: 300,
  });

  // Minimal McpServer duck-type mirroring @modelcontextprotocol/sdk registerTool().
  const handlers = new Map();
  const mockServer = {
    registerTool(name, _config, cb) {
      handlers.set(name, cb);
    },
  };

  let sideEffectCount = 0;
  wrapMcpServer(mockServer, guard, {
    "billing.refund": {
      entity: (args) => String(args.order_id),
      actionHash: (args) =>
        computeActionHash({ amount_cents: args.amount_cents, order_id: args.order_id }),
      nowEpoch: () => SPEC_NOW_EPOCH,
    },
  });

  mockServer.registerTool("billing.refund", { description: "Refund order" }, async (args) => {
    sideEffectCount += 1;
    return { content: [{ type: "text", text: `refunded:${args.order_id}:${args.amount_cents}` }] };
  });

  const refundHandler = handlers.get("billing.refund");
  assert.equal(typeof refundHandler, "function");

  // 1. Missing proof -> throws ProofRejectedError (-32001), side effect never executes.
  await assert.rejects(
    () => refundHandler({ order_id: "ORD-99", amount_cents: 500 }, {}),
    (err) => {
      assert.ok(err instanceof ProofRejectedError);
      assert.equal(err.code, PROOF_REJECTED_CODE);
      assert.equal(err.data.missing_proof, true);
      return true;
    },
  );
  assert.equal(sideEffectCount, 0);

  // 2. Parameter-swap ($5 proof used on $50,000 refund) -> throws -32001.
  const att5 = humanIssuer.signAttestation({
    predicate: "human_approved",
    entity_key: "ORD-99",
    action_hash: computeActionHash({ amount_cents: 500, order_id: "ORD-99" }),
    aud: "https://billing.prod",
    exp: SPEC_NOW_EPOCH + 120,
    nonce: "mw-n1",
  });
  await assert.rejects(
    () =>
      refundHandler(
        { order_id: "ORD-99", amount_cents: 5000000 },
        { _meta: { qadar_proof: { attestations: [att5] } } },
      ),
    (err) => {
      assert.ok(err instanceof ProofRejectedError);
      assert.equal(err.code, PROOF_REJECTED_CODE);
      assert.equal(err.data.rejected_attestations[0].reason, "action_hash_mismatch");
      return true;
    },
  );
  assert.equal(sideEffectCount, 0);

  // 3. Exact valid proof via extra._meta.qadar_proof -> executes side effect.
  const okRes = await refundHandler(
    { order_id: "ORD-99", amount_cents: 500 },
    { _meta: { qadar_proof: { attestations: [att5] } } },
  );
  assert.equal(okRes.content[0].text, "refunded:ORD-99:500");
  assert.equal(sideEffectCount, 1);

  // 4. Replay -> throws -32001 (replay_nonce).
  await assert.rejects(
    () =>
      refundHandler(
        { order_id: "ORD-99", amount_cents: 500 },
        { _meta: { qadar_proof: { attestations: [att5] } } },
      ),
    (err) => {
      assert.ok(err instanceof ProofRejectedError);
      assert.equal(err.data.rejected_attestations[0].reason, "replay_nonce");
      return true;
    },
  );
  assert.equal(sideEffectCount, 1);

  // 5. Streamable HTTP X-Qadar-Proof header extraction via guardMcpToolHandler directly.
  const attHttp = humanIssuer.signAttestation({
    predicate: "human_approved",
    entity_key: "ORD-100",
    action_hash: computeActionHash({ amount_cents: 250, order_id: "ORD-100" }),
    aud: "https://billing.prod",
    exp: SPEC_NOW_EPOCH + 120,
    nonce: "mw-http-1",
  });
  const headerVal = Buffer.from(JSON.stringify({ attestations: [attHttp] }), "utf8").toString(
    "base64url",
  );
  const directGuarded = guardMcpToolHandler(
    guard,
    {
      tool: "billing.refund",
      entity: (args) => String(args.order_id),
      actionHash: (args) =>
        computeActionHash({ amount_cents: args.amount_cents, order_id: args.order_id }),
      nowEpoch: () => SPEC_NOW_EPOCH,
    },
    (args) => ({ refunded: args.order_id }),
  );
  const httpRes = await directGuarded(
    { order_id: "ORD-100", amount_cents: 250 },
    { requestInfo: { headers: { "x-qadar-proof": headerVal } } },
  );
  assert.deepEqual(httpRes, { refunded: "ORD-100" });
});

test("Test 6: Keyless GitHub Actions OIDC RS256, revokedKids, and SignedKeySet in WASM", () => {
  const { privateKey: rsa2048Sk, publicKey: rsa2048Pk } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const { privateKey: rsa1024Sk, publicKey: rsa1024Pk } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 1024,
  });
  const pub2048 = rsa2048Pk.export({ format: "jwk" });
  const pub1024 = rsa1024Pk.export({ format: "jwk" });

  const signJwt = (sk, header, payload) => {
    const h = Buffer.from(JSON.stringify(header), "utf8").toString("base64url");
    const p = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
    const input = `${h}.${p}`;
    const sig = crypto.sign("RSA-SHA256", Buffer.from(input, "ascii"), sk).toString("base64url");
    return `${input}.${sig}`;
  };

  const now = 1_900_000_050;
  const ghaIss = "https://token.actions.githubusercontent.com";
  const snapshot = {
    issuer: ghaIss,
    expires_at: now + 3600,
    keys: [
      { kid: "gh-wasm-1", kty: "RSA", alg: "RS256", use: "sig", n: pub2048.n, e: pub2048.e },
      { kid: "gh-weak-1", kty: "RSA", alg: "RS256", use: "sig", n: pub1024.n, e: pub1024.e },
    ],
  };
  const oidcPolicy = {
    expected_aud: "https://qadar.prod/deploy",
    expected_issuer: ghaIss,
    repository_owner: "ptimizeroracle",
    repository_owner_id: "123456",
    repository_id: "987654",
    repository: "ptimizeroracle/qadar",
    git_ref: "refs/heads/master",
    sha: "deadbeef99",
    job_workflow_ref: "ptimizeroracle/qadar/.github/workflows/ci.yml@refs/heads/master",
    leeway_secs: 0,
  };
  const validClaims = {
    iss: ghaIss,
    aud: "https://qadar.prod/deploy",
    sub: "repo:ptimizeroracle@123456/qadar@987654:ref:refs/heads/master",
    jti: "wasm-jti-1",
    exp: now + 200,
    nbf: now - 50,
    iat: now - 50,
    repository: "ptimizeroracle/qadar",
    repository_id: "987654",
    repository_owner: "ptimizeroracle",
    repository_owner_id: "123456",
    ref: "refs/heads/master",
    sha: "deadbeef99",
    job_workflow_ref: "ptimizeroracle/qadar/.github/workflows/ci.yml@refs/heads/master",
  };

  const validJwt = signJwt(rsa2048Sk, { alg: "RS256", typ: "JWT", kid: "gh-wasm-1" }, validClaims);
  const directOk = verifyOidcJwt(validJwt, snapshot, oidcPolicy, now);
  assert.equal(directOk.valid, true);
  assert.equal(directOk.claims.jti, "wasm-jti-1");
  assert.equal(directOk.claims.parsed_sub.owner_id, "123456");

  // Negative checks in WASM: alg:none, weak 1024-bit RSA, expired JWKS snapshot, revoked kid, spoofed owner_id
  const algNone = signJwt(rsa2048Sk, { alg: "none", kid: "gh-wasm-1" }, validClaims);
  assert.equal(verifyOidcJwt(algNone, snapshot, oidcPolicy, now).valid, false);

  const weakJwt = signJwt(rsa1024Sk, { alg: "RS256", kid: "gh-weak-1" }, validClaims);
  assert.equal(verifyOidcJwt(weakJwt, snapshot, oidcPolicy, now).valid, false);

  assert.equal(
    verifyOidcJwt(validJwt, { ...snapshot, expires_at: now }, oidcPolicy, now).valid,
    false,
  );
  assert.equal(verifyOidcJwt(validJwt, snapshot, oidcPolicy, now, ["gh-wasm-1"]).valid, false);
  const spoofJwt = signJwt(
    rsa2048Sk,
    { alg: "RS256", kid: "gh-wasm-1" },
    { ...validClaims, repository_owner_id: "999999" },
  );
  assert.equal(verifyOidcJwt(spoofJwt, snapshot, oidcPolicy, now).valid, false);

  // Full QadarWasmGuard with keyless OIDC CI + Ed25519 human approver + jti replay + SignedKeySet revocation.
  const authority = generateNodeEd25519Issuer("sec-authority");
  const human = generateNodeEd25519Issuer("human-approver");
  const guard = new QadarWasmGuard({
    trustedIssuers: { "human-approver#h1": human.publicKeyHex },
    rules: [DEPLOY_PROD_RULE],
    oidcPolicies: { "ci-runner": oidcPolicy },
    jwksSnapshots: { [ghaIss]: snapshot },
  });

  const oidcAtt = {
    alg: "github-oidc-rs256",
    kid: "gh-wasm-1",
    oidc_jwt: validJwt,
    signature_hex: "",
    payload: {
      action_hash: "",
      entity_key: "payments",
      exp: now + 200,
      issuer: "ci-runner",
      nonce: "wasm-jti-1",
      predicate: "tests_passed",
      run_id: "gha-wasm",
      seq: 1,
      state_hash: "deadbeef99",
      status: "ok",
    },
  };
  const huAtt = human.signAttestation({
    predicate: "human_approved",
    entity_key: "payments",
    state_hash: "deadbeef99",
    seq: 2,
    exp: now + 200,
    nonce: "hu-wasm-1",
    kid: "h1",
  });

  const v1 = guard.verify({
    tool: "deploy.prod",
    entityKey: "payments",
    stateHash: "deadbeef99",
    proof: { attestations: [oidcAtt, huAtt] },
    nowEpoch: now,
  });
  assert.equal(v1.allowed, true);
  assert.equal(v1.accepted_attestation_count, 2);

  // Replay of same OIDC jti is rejected.
  const huAtt2 = human.signAttestation({
    predicate: "human_approved",
    entity_key: "payments",
    state_hash: "deadbeef99",
    seq: 3,
    exp: now + 200,
    nonce: "hu-wasm-2",
    kid: "h1",
  });
  const vReplay = guard.verify({
    tool: "deploy.prod",
    entityKey: "payments",
    stateHash: "deadbeef99",
    proof: { attestations: [oidcAtt, huAtt2] },
    nowEpoch: now,
  });
  assert.equal(vReplay.allowed, false);
  assert.equal(vReplay.rejected_attestations[0].reason, "replay_nonce");

  // SignedKeySet dynamic revocation in WASM (using domain prefix "qadar/v1/keyset\0" || u64_be(len) || canonical_json).
  const ksPayload = {
    exp: now + 600,
    issued_at: now,
    issuer: "sec-authority",
    revoked_kids: ["human-approver#h1"],
    seq: 1,
    trusted_issuers: {},
  };
  const ksCanon = Buffer.from(JSON.stringify(ksPayload), "utf8");
  const lenBuf = Buffer.alloc(8);
  lenBuf.writeBigUInt64BE(BigInt(ksCanon.length));
  const framed = Buffer.concat([Buffer.from("qadar/v1/keyset\0", "utf8"), lenBuf, ksCanon]);
  const ksSigHex = crypto.sign(null, framed, authority.privateKey).toString("hex");
  const signedKs = { payload: ksPayload, signature_hex: ksSigHex };

  assert.deepEqual(verifySignedKeySet(signedKs, authority.publicKeyHex, now), {
    valid: true,
    error: null,
  });
  assert.deepEqual(guard.applySignedKeySet(signedKs, authority.publicKeyHex, now), {
    valid: true,
    error: null,
  });

  // Stale seq <= 1 rejected.
  assert.equal(guard.applySignedKeySet(signedKs, authority.publicKeyHex, now).valid, false);

  // Human key h1 is now revoked fail-closed.
  const jwt2 = signJwt(
    rsa2048Sk,
    { alg: "RS256", typ: "JWT", kid: "gh-wasm-1" },
    { ...validClaims, jti: "wasm-jti-2" },
  );
  const oidcAtt2 = {
    ...oidcAtt,
    oidc_jwt: jwt2,
    payload: { ...oidcAtt.payload, nonce: "wasm-jti-2" },
  };
  const huAtt3 = human.signAttestation({
    predicate: "human_approved",
    entity_key: "payments",
    state_hash: "deadbeef99",
    seq: 4,
    exp: now + 200,
    nonce: "hu-wasm-3",
    kid: "h1",
  });
  const vRevoked = guard.verify({
    tool: "deploy.prod",
    entityKey: "payments",
    stateHash: "deadbeef99",
    proof: { attestations: [oidcAtt2, huAtt3] },
    nowEpoch: now,
  });
  assert.equal(vRevoked.allowed, false);
  assert.equal(vRevoked.rejected_attestations[0].reason, "key_revoked");
});

#!/usr/bin/env node
/**
 * Build qadar-core to WebAssembly (wasm32-unknown-unknown) and generate
 * Node.js bindings in wasm-sdk/pkg/ using wasm-bindgen.
 */
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sdkRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(sdkRoot, "..");
const qadarCoreDir = path.join(repoRoot, "qadar-core");
const cargoToml = path.join(qadarCoreDir, "Cargo.toml");
const cargoLock = path.join(qadarCoreDir, "Cargo.lock");
const wasmArtifact = path.join(
  qadarCoreDir,
  "target",
  "wasm32-unknown-unknown",
  "wasm-release",
  "qadar_core.wasm",
);
const pkgDir = path.join(sdkRoot, "pkg");

function run(cmd, args, cwd) {
  console.log(`[qadar-wasm] $ ${cmd} ${args.join(" ")}`);
  execFileSync(cmd, args, { cwd, stdio: "inherit" });
}

function readLockedWasmBindgenVersion(lockPath) {
  const lockText = readFileSync(lockPath, "utf8");
  const blocks = lockText.split(/^\[\[package\]\]\s*$/m).slice(1);
  const versions = [];
  for (const block of blocks) {
    const nameMatch = block.match(/^name\s*=\s*"([^"]+)"\s*$/m);
    if (nameMatch && nameMatch[1] === "wasm-bindgen") {
      const verMatch = block.match(/^version\s*=\s*"([^"]+)"\s*$/m);
      if (verMatch) {
        versions.push(verMatch[1]);
      }
    }
  }
  if (versions.length !== 1) {
    throw new Error(
      `Expected exactly 1 locked wasm-bindgen package in ${lockPath}, found ${versions.length}: ${JSON.stringify(versions)}`,
    );
  }
  return versions[0];
}

function verifyWasmBindgenCliVersion(expectedVersion) {
  const rawOutput = execFileSync("wasm-bindgen", ["--version"], {
    cwd: sdkRoot,
    encoding: "utf8",
  }).trim();
  const match = rawOutput.match(/^wasm-bindgen\s+(\S+)$/);
  const installedVersion = match ? match[1] : "";
  if (installedVersion !== expectedVersion) {
    throw new Error(
      `wasm-bindgen CLI version mismatch: expected ${expectedVersion} (from qadar-core/Cargo.lock), found "${rawOutput}"`,
    );
  }
  console.log(`[qadar-wasm] Verified wasm-bindgen CLI ${installedVersion} matches Cargo.lock`);
}

// 1. Verify installed wasm-bindgen CLI exactly matches qadar-core/Cargo.lock (offline-safe).
const lockedWasmBindgenVersion = readLockedWasmBindgenVersion(cargoLock);
verifyWasmBindgenCliVersion(lockedWasmBindgenVersion);

// 2. Compile qadar-core for wasm32-unknown-unknown with the wasm-release profile.
run(
  "cargo",
  [
    "build",
    "--profile",
    "wasm-release",
    "--locked",
    "--manifest-path",
    cargoToml,
    "--target",
    "wasm32-unknown-unknown",
    "--no-default-features",
    "--features",
    "wasm",
  ],
  sdkRoot,
);

// 3. Clean pkg/ and run wasm-bindgen --target nodejs.
rmSync(pkgDir, { recursive: true, force: true });
mkdirSync(pkgDir, { recursive: true });

run(
  "wasm-bindgen",
  ["--target", "nodejs", "--out-dir", pkgDir, wasmArtifact],
  sdkRoot,
);

// 4. Ensure pkg/package.json has zero runtime dependencies and explicitly declares
//    `"type": "commonjs"` so Node can load pkg/qadar_core.js via createRequire().
const pkgJsonPath = path.join(pkgDir, "package.json");
let pkgMeta = {};
try {
  pkgMeta = JSON.parse(readFileSync(pkgJsonPath, "utf8"));
} catch {
  pkgMeta = { name: "qadar-core-wasm", main: "qadar_core.js" };
}
if (pkgMeta.dependencies && Object.keys(pkgMeta.dependencies).length > 0) {
  throw new Error(
    `Expected zero npm dependencies in ${pkgJsonPath}, found: ${JSON.stringify(pkgMeta.dependencies)}`,
  );
}
if (pkgMeta.type !== "commonjs") {
  pkgMeta.type = "commonjs";
  writeFileSync(pkgJsonPath, `${JSON.stringify(pkgMeta, null, 2)}\n`, "utf8");
}

const bgWasmPath = path.join(pkgDir, "qadar_core_bg.wasm");
const bgStat = statSync(bgWasmPath);
console.log(
  `[qadar-wasm] Built ${path.relative(repoRoot, bgWasmPath)} (${bgStat.size} bytes)`,
);

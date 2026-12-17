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
const wasmArtifact = path.join(
  qadarCoreDir,
  "target",
  "wasm32-unknown-unknown",
  "release",
  "qadar_core.wasm",
);
const pkgDir = path.join(sdkRoot, "pkg");

function run(cmd, args, cwd) {
  console.log(`[qadar-wasm] $ ${cmd} ${args.join(" ")}`);
  execFileSync(cmd, args, { cwd, stdio: "inherit" });
}

// 1. Compile qadar-core for wasm32-unknown-unknown with only the `wasm` feature.
run(
  "cargo",
  [
    "build",
    "--release",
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

// 2. Clean pkg/ and run wasm-bindgen --target nodejs.
rmSync(pkgDir, { recursive: true, force: true });
mkdirSync(pkgDir, { recursive: true });

run(
  "wasm-bindgen",
  ["--target", "nodejs", "--out-dir", pkgDir, wasmArtifact],
  sdkRoot,
);

// 3. Ensure pkg/package.json explicitly declares `"type": "commonjs"` so Node
//    can load pkg/qadar_core.js via createRequire() even inside an ESM package.
const pkgJsonPath = path.join(pkgDir, "package.json");
let pkgMeta = {};
try {
  pkgMeta = JSON.parse(readFileSync(pkgJsonPath, "utf8"));
} catch {
  pkgMeta = { name: "qadar-core-wasm", main: "qadar_core.js" };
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

#!/usr/bin/env node
// Test coverage of the native app and the shared crates, one report per crate:
//   node scripts/quality/gpui-coverage.mjs [<crate-dir>...]
// Writes coverage/gpui/<crate>.json (totals) and coverage/gpui/<crate>.lcov (repo-relative paths).
// Crates can be measured at the same time in separate runs.
// Needs cargo-llvm-cov and llvm-tools-preview, or LLVM_COV/LLVM_PROFDATA. See quality/README.md.
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { GPUI_COVERAGE, gpuiCrates } from "./metrics.mjs";

function llvmCov(crate, ...args) {
  const manifest = ["--manifest-path", join(crate, "Cargo.toml")];
  // Never a shared build folder: a report also picks up test binaries of other crates that happen
  // to have the same name (the app and ec-practice both have a `parity` test).
  const target = resolve(crate, "target/llvm-cov-target");
  const env = { ...process.env, CARGO_TARGET_DIR: undefined, CARGO_LLVM_COV_TARGET_DIR: target };
  const r = spawnSync("cargo", ["llvm-cov", ...args, ...manifest], { stdio: "inherit", env });
  if (r.error) throw r.error;
  return r.status === 0;
}

function makePathsRelative(lcov) {
  const prefix = `SF:${resolve(".")}/`;
  const lines = readFileSync(lcov, "utf8").split("\n");
  const relative = lines.map((l) => (l.startsWith(prefix) ? `SF:${l.slice(prefix.length)}` : l));
  writeFileSync(lcov, relative.join("\n"));
}

// Reports are written even if a test failed, but the crate still counts as failed.
function measure(crate) {
  const name = join(GPUI_COVERAGE, basename(crate));
  // Profiles of an earlier run would be merged into this report.
  if (!llvmCov(crate, "clean", "--profraw-only")) return false;
  const passed = llvmCov(crate, "--locked", "--all-features", "--no-report");
  const written =
    llvmCov(crate, "report", "--lcov", "--output-path", `${name}.lcov`) &&
    llvmCov(crate, "report", "--json", "--summary-only", "--output-path", `${name}.json`);
  if (written) makePathsRelative(`${name}.lcov`);
  return passed && written;
}

mkdirSync(GPUI_COVERAGE, { recursive: true });
const only = process.argv.slice(2);
const failed = (only.length ? only : gpuiCrates()).filter((crate) => !measure(crate));
if (failed.length) console.error(`Coverage failed for: ${failed.join(", ")}`);
process.exitCode = failed.length ? 1 : 0;

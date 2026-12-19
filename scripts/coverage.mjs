#!/usr/bin/env node
// Measures the unit-test coverage of both halves of the project and writes every
// report to one place, so the coverage gates, repowise and any other tool read the
// same numbers:
//
//   coverage/lcov.info              TypeScript (vitest, v8)
//   coverage/coverage-summary.json  TypeScript per-file summary (vitest)
//   coverage/rust/lcov.info         Rust (cargo llvm-cov)
//   coverage/rust/summary.json      Rust totals (cargo llvm-cov)
//   coverage/summary.json           both halves, grouped like the vitest gates
//
// Usage: node scripts/coverage.mjs [--ts | --rust] [--update-floor] [--repowise] [--keep-build]
//   --ts / --rust     measure only one half (default: both)
//   --update-floor    raise the UI gate in coverage-thresholds.json to the measured
//                     coverage, never above the logic layer's target and never down
//   --repowise        ingest the lcov reports into repowise (`repowise coverage add`)
//   --keep-build      keep the instrumented Rust build (target/llvm-cov-target, tens
//                     of GB) for faster repeat runs; by default every run removes it
//
// Rust needs: cargo install cargo-llvm-cov && rustup component add llvm-tools-preview

import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmdirSync,
  writeFileSync,
} from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const crate = join(root, "src-tauri");
const reports = join(root, "coverage");
const rustReports = join(reports, "rust");
const thresholdsPath = join(root, "coverage-thresholds.json");
const METRICS = ["statements", "branches", "functions", "lines"];

// Must match the threshold globs in vite.config.ts.
const GROUPS = {
  logic: /^src\/(utils|domain|application|state|adapters|presentation)\//,
  ui: /^src\/(components|routes|hooks|chessground|styles|translation)\//,
};

const args = new Set(process.argv.slice(2));
const known = new Set(["--ts", "--rust", "--update-floor", "--repowise", "--keep-build"]);
for (const arg of args) {
  if (!known.has(arg)) {
    console.error(`Unknown option ${arg}. See the header of scripts/coverage.mjs.`);
    process.exit(2);
  }
}
const measureTs = args.has("--ts") || !args.has("--rust");
const measureRust = args.has("--rust") || !args.has("--ts");

function run(command, commandArgs, options = {}) {
  console.log(`\n$ ${command} ${commandArgs.join(" ")}`);
  const result = spawnSync(command, commandArgs, { stdio: "inherit", cwd: root, ...options });
  if (result.error) throw result.error;
  return result.status ?? 1;
}

// cargo-llvm-cov needs rustup's llvm-tools-preview component, and the compiler must come from
// the same toolchain: a newer rustc writes profiles its llvm-profdata cannot read. A rust that
// rustup does not manage (e.g. Homebrew's) may be first on PATH even under `rustup run`, so when
// rustup exists, call the toolchain's own cargo and rustc by path.
// COVERAGE_RUST_TOOLCHAIN picks the toolchain (default: stable).
function rustupWhich(tool) {
  const toolchain = process.env.COVERAGE_RUST_TOOLCHAIN ?? "stable";
  const result = spawnSync("rustup", ["which", "--toolchain", toolchain, tool], {
    encoding: "utf8",
  });
  return result.status === 0 ? result.stdout.trim() : null;
}
const toolchainCargo = rustupWhich("cargo");
const toolchainRustc = rustupWhich("rustc");
function cargo(cargoArgs, options = {}) {
  if (!toolchainCargo || !toolchainRustc) return run("cargo", cargoArgs, options);
  return run(toolchainCargo, cargoArgs, {
    ...options,
    env: { ...process.env, RUSTC: toolchainRustc },
  });
}

const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const percent = (covered, total) => (total === 0 ? 100 : (100 * covered) / total);
// Two decimals, rounded down, so a floor taken from a measurement still passes it.
const floor2 = (value) => Math.floor(value * 100) / 100;

let failed = false;
const summary = { measuredAt: new Date().toISOString(), commit: gitHead() };

function gitHead() {
  const result = spawnSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" });
  return result.status === 0 ? result.stdout.trim() : null;
}

function measureTypeScript() {
  // vitest empties coverage/ first, so it runs before the Rust half writes into it.
  // A failed gate still writes the reports (reportOnFailure), so they stay usable.
  // vitest's own bin, not `pnpm exec`, which may first re-check the install.
  const vitest = join(root, "node_modules", ".bin", "vitest");
  const status = run(
    process.platform === "win32" ? `"${vitest}"` : vitest,
    ["run", "--coverage", "--coverage.reportOnFailure"],
    { shell: process.platform === "win32" },
  );
  if (status !== 0) failed = true;

  const perFile = readJson(join(reports, "coverage-summary.json"));
  const groups = {};
  for (const [name, pattern] of Object.entries(GROUPS)) {
    const totals = Object.fromEntries(METRICS.map((m) => [m, { covered: 0, total: 0 }]));
    for (const [file, data] of Object.entries(perFile)) {
      if (file === "total") continue;
      if (!pattern.test(relative(root, file).split(sep).join("/"))) continue;
      for (const metric of METRICS) {
        totals[metric].covered += data[metric].covered;
        totals[metric].total += data[metric].total;
      }
    }
    groups[name] = Object.fromEntries(
      METRICS.map((m) => [m, percent(totals[m].covered, totals[m].total)]),
    );
  }
  groups.all = Object.fromEntries(METRICS.map((m) => [m, perFile.total[m].pct]));
  summary.typescript = { status, lcov: "coverage/lcov.info", groups };
}

function measureRustCrate() {
  mkdirSync(rustReports, { recursive: true });
  // tauri::generate_context! needs the frontend folder and the bundled extension
  // to exist at compile time; their contents do not matter to the unit tests.
  const dist = join(root, "dist");
  const createdDist = !existsSync(dist);
  mkdirSync(dist, { recursive: true });
  try {
    if (!existsSync(join(root, "aixchess.duckdb_extension"))) {
      if (run(process.execPath, [join(root, "scripts/prepare-aix-extension.mjs")]) !== 0) {
        failed = true;
        return;
      }
    }
    measureInstrumentedBuild();
  } finally {
    // The instrumented build runs to tens of GB and is rebuilt on demand.
    if (!args.has("--keep-build") && cargo(["llvm-cov", "clean"], { cwd: crate }) !== 0) {
      failed = true;
    }
    if (createdDist && readdirSync(dist).length === 0) rmdirSync(dist);
  }
}

function measureInstrumentedBuild() {
  // Profiles left by an earlier run (possibly from another toolchain) would be
  // merged into this report, or fail to merge, so they go first.
  if (cargo(["llvm-cov", "clean", "--workspace"], { cwd: crate }) !== 0) {
    failed = true;
    return;
  }
  const status = cargo(["llvm-cov", "--locked", "--no-report"], { cwd: crate });
  if (status !== 0) failed = true;
  const lcov = join(rustReports, "lcov.info");
  const json = join(rustReports, "summary.json");
  if (
    cargo(["llvm-cov", "report", "--lcov", "--output-path", lcov], { cwd: crate }) !== 0 ||
    cargo(["llvm-cov", "report", "--json", "--summary-only", "--output-path", json], {
      cwd: crate,
    }) !== 0
  ) {
    failed = true;
    return;
  }
  // cargo llvm-cov writes absolute paths; vitest's lcov is repo-relative. Make both
  // relative so the reports read the same from any checkout or CI artifact.
  const absolute = `SF:${root.split(sep).join("/")}`;
  writeFileSync(
    lcov,
    readFileSync(lcov, "utf8")
      .split("\n")
      .map((line) => (line.startsWith(absolute) ? `SF:${line.slice(absolute.length)}` : line))
      .join("\n"),
  );

  const totals = readJson(json).data[0].totals;
  summary.rust = {
    status,
    lcov: "coverage/rust/lcov.info",
    totals: Object.fromEntries(
      // Stable Rust records no branches (that needs nightly and --branch): null, not 0 %.
      ["lines", "functions", "regions", "branches"].map((m) => [
        m,
        totals[m].count === 0 ? null : totals[m].percent,
      ]),
    ),
  };
}

function updateFloor() {
  const groups = summary.typescript?.groups;
  if (!groups) return;
  const thresholds = readJson(thresholdsPath);
  const changes = [];
  for (const metric of METRICS) {
    const target = thresholds.logic[metric];
    const next = Math.min(target, Math.max(thresholds.ui[metric], floor2(groups.ui[metric])));
    if (next !== thresholds.ui[metric]) {
      changes.push(`${metric} ${thresholds.ui[metric]} -> ${next}`);
      thresholds.ui[metric] = next;
    }
  }
  writeFileSync(thresholdsPath, `${JSON.stringify(thresholds, null, 2)}\n`);
  console.log(
    changes.length
      ? `\nUI floor raised: ${changes.join(", ")}`
      : "\nUI floor already matches the measured coverage.",
  );
}

function reportFloorGap() {
  const groups = summary.typescript?.groups;
  if (!groups) return;
  const thresholds = readJson(thresholdsPath);
  const behind = METRICS.filter(
    (m) => thresholds.ui[m] < thresholds.logic[m] && floor2(groups.ui[m]) > thresholds.ui[m],
  );
  if (behind.length > 0 && !args.has("--update-floor")) {
    console.log(
      `\nUI coverage is above its floor (${behind.join(", ")}). ` +
        "Run `pnpm coverage:update` and commit coverage-thresholds.json so the gate keeps no headroom.",
    );
  }
}

function ingestIntoRepowise() {
  const paths = [summary.typescript?.lcov, summary.rust?.lcov].filter(Boolean);
  if (paths.length === 0) return;
  const which = spawnSync("repowise", ["--version"], { stdio: "ignore" });
  if (which.error || which.status !== 0) {
    console.error("\nrepowise is not installed; skipping the coverage ingest.");
    failed = true;
    return;
  }
  if (run("repowise", ["coverage", "add", ...paths]) !== 0) failed = true;
}

function printSummary() {
  // Rounded down like the floor, so a printed value never claims more than the gate sees.
  const fmt = (value) =>
    value === null ? "   n/a  " : `${floor2(value).toFixed(2).padStart(6)} %`;
  console.log("\nCoverage summary");
  if (summary.typescript) {
    console.log("  TypeScript        statements  branches   functions  lines");
    const thresholds = readJson(thresholdsPath);
    for (const [name, values] of Object.entries(summary.typescript.groups)) {
      console.log(`  ${name.padEnd(16)}${METRICS.map((m) => fmt(values[m])).join("   ")}`);
      if (thresholds[name]) {
        console.log(
          `  ${"  gate".padEnd(16)}${METRICS.map((m) => fmt(thresholds[name][m])).join("   ")}`,
        );
      }
    }
  }
  if (summary.rust) {
    const t = summary.rust.totals;
    console.log("  Rust              lines      functions  regions    branches");
    console.log(
      `  ${"src-tauri".padEnd(16)}${[t.lines, t.functions, t.regions, t.branches].map(fmt).join("   ")}`,
    );
  }
}

if (measureTs) measureTypeScript();
if (measureRust) measureRustCrate();
if (args.has("--update-floor")) updateFloor();
reportFloorGap();
mkdirSync(reports, { recursive: true });
writeFileSync(join(reports, "summary.json"), `${JSON.stringify(summary, null, 2)}\n`);
printSummary();
if (args.has("--repowise")) ingestIntoRepowise();
process.exitCode = failed ? 1 : 0;

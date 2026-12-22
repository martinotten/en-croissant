#!/usr/bin/env node
// Diff coverage: the share of changed executable lines and branches that some test executes.
//   node scripts/quality/diff-coverage.mjs [--gpui] <base-sha> <lcov>...
// --gpui checks the native app and the shared crates instead of React and Tauri.
// Merges all lcov reports (unit, E2E, Rust), so a line counts as covered if any suite runs it.
// Thresholds: quality/config.json thresholds.diffCoverage. See quality/README.md.
import { execFileSync } from "node:child_process";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";

export const isSource = (f) =>
  /^(src\/.+\.tsx?|src-tauri\/src\/.+\.rs)$/.test(f) &&
  !/\.test\.tsx?$|\/tests\/|\.d\.ts$|^src\/bindings\/generated\.ts$|^src\/routeTree\.gen\.ts$/.test(
    f,
  );

export const isGpuiSource = (f) => /^(apps\/ec-gpui|crates\/[^/]+)\/src\/.+\.rs$/.test(f);

const normalize = (file, root) => {
  const abs = resolve(root, file.replace(/^file:\/\//, ""));
  return relative(root, abs);
};

const max = (map, key, hits) => map.set(key, Math.max(map.get(key) ?? 0, hits));

// Applies one lcov record line to the record `rec` ({ cov, ordinals }).
// Branches are keyed by line and their order on that line, not by the report's block id: the unit
// (vitest SSR) and E2E (Vite client) transforms number the same source branch differently.
function lcovLine(rec, line) {
  if (line.startsWith("DA:")) {
    const [n, hits] = line.slice(3).split(",");
    max(rec.cov.lines, Number(n), Number(hits));
  } else if (line.startsWith("BRDA:")) {
    const [n, , , hits] = line.slice(5).split(",");
    const i = rec.ordinals.get(n) ?? 0;
    rec.ordinals.set(n, i + 1);
    max(rec.cov.branches, `${n},#${i}`, hits === "-" ? 0 : Number(hits));
  }
}

export function parseLcov(texts, root = process.cwd()) {
  const files = new Map();
  const entry = (f) => {
    if (!files.has(f)) files.set(f, { lines: new Map(), branches: new Map() });
    return files.get(f);
  };
  for (const text of texts) {
    let rec = null;
    for (const line of text.split("\n")) {
      if (line.startsWith("SF:"))
        rec = { cov: entry(normalize(line.slice(3).trim(), root)), ordinals: new Map() };
      else if (line.startsWith("end_of_record")) rec = null;
      else if (rec) lcovLine(rec, line);
    }
  }
  return files;
}

function hunkLines(header) {
  const m = header.match(/\+(\d+)(?:,(\d+))?/);
  const start = Number(m[1]);
  const count = m[2] === undefined ? 1 : Number(m[2]);
  return Array.from({ length: count }, (_, i) => start + i);
}

// `git diff -U0` output -> file -> set of added/changed line numbers in the new version.
export function changedLines(diff) {
  const out = new Map();
  let file = null;
  for (const line of diff.split("\n")) {
    if (line.startsWith("+++ ")) file = line === "+++ /dev/null" ? null : line.slice(6);
    else if (line.startsWith("@@") && file) {
      if (!out.has(file)) out.set(file, new Set());
      for (const n of hunkLines(line)) out.get(file).add(n);
    }
  }
  for (const [f, s] of out) if (!s.size) out.delete(f);
  return out;
}

// Adds one changed file's lines and branches to `result`.
function countFile(result, { file, set, cov }) {
  for (const n of [...set].sort((a, b) => a - b)) {
    if (!cov.lines.has(n)) continue; // not executable
    result.lines.total++;
    if (cov.lines.get(n) > 0) result.lines.covered++;
    else result.uncovered.push(`${file}:${n}`);
  }
  for (const [key, hits] of cov.branches) {
    if (!set.has(Number(key.split(",")[0]))) continue;
    result.branches.total++;
    if (hits > 0) result.branches.covered++;
  }
}

export function diffCoverage(coverage, changed, { isSource: src = isSource } = {}) {
  const result = {
    lines: { covered: 0, total: 0 },
    branches: { covered: 0, total: 0 },
    uncovered: [],
    missingFiles: [],
  };
  for (const [file, set] of changed) {
    if (!src(file)) continue;
    const cov = coverage.get(file);
    if (cov) countFile(result, { file, set, cov });
    else result.missingFiles.push(file);
  }
  return result;
}

const pct = ({ covered, total }) => (total ? (100 * covered) / total : 100);

function failures(r, t, missingReports) {
  const fail = [];
  if (missingReports.length) fail.push(`coverage report(s) missing: ${missingReports.join(", ")}`);
  if (pct(r.lines) < t.lines) fail.push(`lines ${pct(r.lines).toFixed(1)}% < ${t.lines}%`);
  if (pct(r.branches) < t.branches)
    fail.push(`branches ${pct(r.branches).toFixed(1)}% < ${t.branches}%`);
  if (r.missingFiles.length)
    fail.push(`changed source files in no coverage report: ${r.missingFiles.join(", ")}`);
  return fail;
}

function summary(r, t, fail) {
  return [
    "### Diff coverage",
    `Changed lines: ${r.lines.covered}/${r.lines.total} covered (${pct(r.lines).toFixed(1)}%, gate ${t.lines}%)`,
    `Changed branches: ${r.branches.covered}/${r.branches.total} covered (${pct(r.branches).toFixed(1)}%, gate ${t.branches}%)`,
    ...(fail.length ? ["", "FAILED:", ...fail.map((f) => `  ${f}`)] : []),
    ...(r.uncovered.length
      ? ["", "Uncovered changed lines:", ...r.uncovered.map((u) => `  ${u}`)]
      : []),
  ].join("\n");
}

function main(args) {
  const gpui = args[0] === "--gpui";
  const [base, ...reports] = gpui ? args.slice(1) : args;
  const paths = gpui ? ["apps/ec-gpui/src", "crates"] : ["src", "src-tauri/src"];
  if (!base || !reports.length) {
    console.error("usage: diff-coverage.mjs [--gpui] <base-sha> <lcov>...");
    return 2;
  }
  const present = reports.filter((r) => existsSync(r));
  const coverage = parseLcov(present.map((r) => readFileSync(r, "utf8")));
  const diff = execFileSync(
    "git",
    [
      "-c",
      "core.quotePath=false",
      "diff",
      "-U0",
      "--no-color",
      "--src-prefix=a/",
      "--dst-prefix=b/",
      `${base}...HEAD`,
      "--",
      ...paths,
    ],
    {
      encoding: "utf8",
      maxBuffer: 1 << 28,
    },
  );
  const r = diffCoverage(coverage, changedLines(diff), {
    isSource: gpui ? isGpuiSource : isSource,
  });
  const t = JSON.parse(readFileSync("quality/config.json", "utf8")).thresholds.diffCoverage;
  const fail = failures(
    r,
    t,
    reports.filter((x) => !present.includes(x)),
  );
  const text = summary(r, t, fail);
  console.log(text);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);
  return fail.length ? 1 : 0;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href)
  process.exitCode = main(process.argv.slice(2));

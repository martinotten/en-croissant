#!/usr/bin/env node
// Quality ratchet. Usage:
//   node scripts/quality/quality.mjs check  <ts|rust|gpui>   measure and compare with the baseline
//   node scripts/quality/quality.mjs update <ts|rust|gpui> [--from <measured.json>]
//                                                       tighten the baseline (refuses on any regression)
//   node scripts/quality/quality.mjs guard  <base-sha>  fail if baseline or gate config got looser than at <base-sha>
// See quality/README.md.
import { execFileSync } from "node:child_process";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { AREAS, collectGpui, collectRust, collectTs } from "./metrics.mjs";
import {
  applyRenames,
  compare,
  loosenedBaseline,
  loosenedClippyToml,
  loosenedConfig,
  loosenedOxlint,
  parseSimpleToml,
  sortDeep,
  tighten,
} from "./ratchet.mjs";

const CONFIG = "quality/config.json";
const OXLINT = "quality/oxlintrc.json";
const CLIPPY = ["src-tauri/clippy.toml", "quality/clippy.toml"];
// Rust compiles per-OS code (#[cfg(target_os)]) and measures coverage per OS, so its baseline is
// kept per platform; CI checks the linux one. TypeScript is the same everywhere.
const baselinePath = (area, platform = process.platform) =>
  area === "ts" ? "quality/baseline/ts.json" : `quality/baseline/${area}.${platform}.json`;
const MEASURED_DIR = "reports/quality";

const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const git = (...args) => execFileSync("git", args, { encoding: "utf8", maxBuffer: 1 << 28 });

function report(lines) {
  const text = lines.join("\n");
  console.log(text);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);
}

const fmt = (i) => `  ${i.metric}  ${i.file}  ${i.rule}: baseline ${i.baseline}, now ${i.measured}`;

function measure(area) {
  const config = readJson(CONFIG);
  if (area === "ts") return collectTs(config);
  if (area === "rust") return collectRust(config);
  if (area === "gpui") return collectGpui(config);
  throw new Error(`unknown area "${area}", expected one of ${AREAS.join(", ")}`);
}

// Kept as a CI artifact, so a baseline for a platform can be created from a real run there
// (`update <area> --from <file>`; update still refuses anything looser than an existing baseline).
function saveMeasured(area, values) {
  mkdirSync(MEASURED_DIR, { recursive: true });
  const file = `${MEASURED_DIR}/${area}.${process.platform}.json`;
  const measured = { area, platform: process.platform, values: sortDeep(values) };
  writeFileSync(file, `${JSON.stringify(measured, null, 2)}\n`);
}

// The committed baseline, with files renamed since it was last written moved to their new path,
// so a moved file keeps its allowance. (A rename git can see: tracked or `git add`ed.)
function loadBaseline(path) {
  const values = readJson(path).values;
  const since = git("log", "-1", "--format=%H", "--", path).trim();
  return since ? applyRenames(values, renamesSince(since, null)) : values;
}

function check(area) {
  const { values, justified } = measure(area);
  saveMeasured(area, values);
  const path = baselinePath(area);
  if (!existsSync(path))
    throw new Error(`${path} missing; create it with: quality.mjs update ${area}`);
  const { regressions, stale } = compare(values, loadBaseline(path));
  const out = [`### Quality ratchet (${area})`];
  if (regressions.length)
    out.push("", `${regressions.length} regression(s), fix the code:`, ...regressions.map(fmt));
  if (stale.length)
    out.push(
      "",
      `${stale.length} improvement(s) not yet locked in. Run \`pnpm quality:update:${area}\` and commit ${path}:`,
      ...stale.map(fmt),
    );
  if (justified.length)
    out.push("", `Suppressions with a reason (review them):`, ...justified.map((j) => `  ${j}`));
  if (!regressions.length && !stale.length) out.push("", "No regressions; baseline is up to date.");
  report(out);
  return regressions.length || stale.length ? 1 : 0;
}

function update(area, from) {
  const measured = from ? readJson(from) : { ...measure(area), platform: process.platform };
  if (measured.area && measured.area !== area)
    throw new Error(`${from} holds "${measured.area}" metrics`);
  const { values } = measured;
  const path = baselinePath(area, measured.platform);
  const old = existsSync(path) ? loadBaseline(path) : null;
  if (old) {
    const { regressions } = compare(values, old);
    if (regressions.length) {
      report([`Refusing to loosen ${path}; fix these first:`, ...regressions.map(fmt)]);
      return 1;
    }
  }
  mkdirSync("quality/baseline", { recursive: true });
  const next = old ? tighten(values, old) : sortDeep(values);
  writeFileSync(path, `${JSON.stringify({ area, values: next }, null, 2)}\n`);
  console.log(`wrote ${path}`);
  return 0;
}

function atBase(sha, path) {
  try {
    return execFileSync("git", ["show", `${sha}:${path}`], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
  } catch {
    return null; // not present at the base commit
  }
}

// Renames between `sha` and HEAD, or the working tree when `to` is null.
function renamesSince(sha, to = "HEAD") {
  const map = new Map();
  const args = ["diff", "--name-status", "-M", sha, ...(to ? [to] : [])];
  for (const line of git(...args).split("\n")) {
    const [status, oldPath, newPath] = line.split("\t");
    if (status?.startsWith("R")) map.set(oldPath, newPath);
  }
  return map;
}

const describe = (l) => `${l.setting}: ${JSON.stringify(l.before)} -> ${JSON.stringify(l.after)}`;

// Every baseline file at the base commit or in the working tree.
function baselineFiles(sha) {
  const atSha = git("ls-tree", "--name-only", sha, "quality/baseline/").split("\n");
  const now = existsSync("quality/baseline")
    ? readdirSync("quality/baseline").map((f) => `quality/baseline/${f}`)
    : [];
  return [...new Set([...atSha, ...now])].filter((f) => f.endsWith(".json"));
}

// [path, (before, after) => descriptions of what got looser]
function guardedFiles(sha, renames) {
  const baseline = (b, a) =>
    loosenedBaseline(JSON.parse(b).values, JSON.parse(a).values, renames).map(
      (l) => `${l.metric}  ${l.file}  ${l.rule}: ${String(l.before)} -> ${String(l.after)}`,
    );
  return [
    ...baselineFiles(sha).map((path) => [path, baseline]),
    [CONFIG, (b, a) => loosenedConfig(JSON.parse(b), JSON.parse(a)).map(describe)],
    [OXLINT, (b, a) => loosenedOxlint(JSON.parse(b), JSON.parse(a)).map(describe)],
    ...CLIPPY.map((path) => [
      path,
      (b, a) => loosenedClippyToml(parseSimpleToml(b), parseSimpleToml(a)).map(describe),
    ]),
  ];
}

function guardFile(sha, path, loosened) {
  const before = atBase(sha, path);
  if (!before) return []; // the gate did not exist at the base commit
  if (!existsSync(path)) return [`${path} was deleted`];
  return loosened(before, readFileSync(path, "utf8")).map((p) => `${path}  ${p}`);
}

function guard(sha) {
  if (!sha) throw new Error("guard needs the base commit SHA");
  const renames = renamesSince(sha);
  const problems = guardedFiles(sha, renames).flatMap(([path, fn]) => guardFile(sha, path, fn));
  report([
    `### Quality gates vs ${sha.slice(0, 8)}`,
    problems.length ? "Gates may only get stricter. Loosened:" : "No gate was loosened.",
    ...problems.map((p) => `  ${p}`),
  ]);
  return problems.length ? 1 : 0;
}

const [cmd, arg, flag, flagValue] = process.argv.slice(2);
const commands = { check, update, guard };
if (!commands[cmd]) {
  console.error("usage: quality.mjs check|update <ts|rust|gpui> | guard <base-sha>");
  process.exit(2);
}
try {
  process.exitCode = commands[cmd](arg, flag === "--from" ? flagValue : undefined);
} catch (e) {
  console.error(e.message);
  process.exitCode = 1;
}

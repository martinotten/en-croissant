#!/usr/bin/env node
// Quality ratchet for the native app and the shared crates. Usage:
//   node scripts/quality/quality.mjs check             measure and compare with the baseline
//   node scripts/quality/quality.mjs update [<measured.json>]
//                                                      tighten the baseline (refuses on any regression)
//   node scripts/quality/quality.mjs guard <base-sha>  fail if baseline or gate config got looser than at <base-sha>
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
import { collect } from "./metrics.mjs";
import {
  applyRenames,
  compare,
  loosenedBaseline,
  loosenedClippyToml,
  loosenedConfig,
  parseSimpleToml,
  sortDeep,
  tighten,
} from "./ratchet.mjs";

const CONFIG = "quality/config.json";
const CLIPPY = "quality/clippy.toml";
// Rust compiles per-OS code (#[cfg(target_os)]) and measures coverage per OS, so the baseline is
// kept per platform; CI checks the linux one.
const baselinePath = (platform = process.platform) => `quality/baseline/gpui.${platform}.json`;
const MEASURED_DIR = "reports/quality";

const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const git = (...args) => execFileSync("git", args, { encoding: "utf8", maxBuffer: 1 << 28 });

function report(lines) {
  const text = lines.join("\n");
  console.log(text);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);
}

const fmt = (i) => `  ${i.metric}  ${i.file}  ${i.rule}: baseline ${i.baseline}, now ${i.measured}`;

const measure = () => collect(readJson(CONFIG));

// Kept as a CI artifact, so a baseline for a platform can be created from a real run there
// (`update <file>`; update still refuses anything looser than an existing baseline).
function saveMeasured(values) {
  mkdirSync(MEASURED_DIR, { recursive: true });
  const measured = { platform: process.platform, values: sortDeep(values) };
  const file = `${MEASURED_DIR}/gpui.${process.platform}.json`;
  writeFileSync(file, `${JSON.stringify(measured, null, 2)}\n`);
}

// The committed baseline, with files renamed since it was last written moved to their new path,
// so a moved file keeps its allowance. (A rename git can see: tracked or `git add`ed.)
function loadBaseline(path) {
  const values = readJson(path).values;
  const since = git("log", "-1", "--format=%H", "--", path).trim();
  return since ? applyRenames(values, renamesSince(since, null)) : values;
}

function check() {
  const { values, justified } = measure();
  saveMeasured(values);
  const path = baselinePath();
  if (!existsSync(path))
    throw new Error(`${path} missing; create it with: quality.mjs update`);
  const { regressions, stale } = compare(values, loadBaseline(path));
  const out = ["### Quality ratchet"];
  if (regressions.length)
    out.push("", `${regressions.length} regression(s), fix the code:`, ...regressions.map(fmt));
  if (stale.length)
    out.push(
      "",
      `${stale.length} improvement(s) not yet locked in. Run \`node scripts/quality/quality.mjs update\` and commit ${path}:`,
      ...stale.map(fmt),
    );
  if (justified.length)
    out.push("", `Suppressions with a reason (review them):`, ...justified.map((j) => `  ${j}`));
  if (!regressions.length && !stale.length) out.push("", "No regressions; baseline is up to date.");
  report(out);
  return regressions.length || stale.length ? 1 : 0;
}

function update(from) {
  const measured = from ? readJson(from) : { ...measure(), platform: process.platform };
  const { values } = measured;
  const path = baselinePath(measured.platform);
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
  writeFileSync(path, `${JSON.stringify({ values: next }, null, 2)}\n`);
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
  return [...new Set([...atSha, ...now])].filter((f) => /\/gpui\.\w+\.json$/.test(f));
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
    [CLIPPY, (b, a) => loosenedClippyToml(parseSimpleToml(b), parseSimpleToml(a)).map(describe)],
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

const [cmd, arg] = process.argv.slice(2);
const commands = { check, update, guard };
if (!commands[cmd]) {
  console.error("usage: quality.mjs check | update [<measured.json>] | guard <base-sha>");
  process.exit(2);
}
try {
  process.exitCode = commands[cmd](arg);
} catch (e) {
  console.error(e.message);
  process.exitCode = 1;
}

#!/usr/bin/env node
// Mutation testing of the changed code only, with cargo-mutants.
//   node scripts/quality/mutation.mjs changed <base-sha> [<crate-dir>...]
//       default: every crate. MUTATION_SHARD=k/n runs one part of n; MUTATION_RESULT=<file> saves
//       the counts there instead of applying the gate.
//   node scripts/quality/mutation.mjs combine <file>...
//       applies the gate to saved counts
// The score (killed / (killed + survived)) must reach quality/config.json thresholds.mutation.rust.
import { execFileSync, spawnSync } from "node:child_process";
import {
  appendFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { crates } from "./metrics.mjs";

// Fixed prefixes so diff.noprefix / diff.mnemonicPrefix in the user's git config don't change paths.
export const DIFF_PREFIX = ["--src-prefix=a/", "--dst-prefix=b/"];

const git = (...args) => execFileSync("git", args, { encoding: "utf8", maxBuffer: 1 << 28 });

export function score({ killed, survived }) {
  const total = killed + survived;
  return total ? (100 * killed) / total : 100;
}

function report(lines) {
  console.log(lines.join("\n"));
  if (process.env.GITHUB_STEP_SUMMARY)
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${lines.join("\n")}\n`);
}

const threshold = () =>
  JSON.parse(readFileSync("quality/config.json", "utf8")).thresholds.mutation.rust;

// cargo-mutants exit codes that still mean "the mutants were tested": 0 all caught, 2 some
// missed, 3 some timed out. Anything else (4: the unmutated baseline failed, 1/70: errors) means
// nothing was measured, which is not a pass.
export const CARGO_MUTANTS_TESTED = new Set([0, 2, 3]);

function readMissed(dir) {
  const file = join(dir, "missed.txt");
  if (!existsSync(file)) return [];
  return readFileSync(file, "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((l) => `  ${l}`);
}

export function rustCounts(result) {
  return { killed: result.caught + (result.timeout ?? 0), survived: result.missed };
}

function crateDiff(base, crate) {
  const range = `${base}...HEAD`;
  return git(
    "diff",
    "--no-color",
    ...DIFF_PREFIX,
    `--relative=${crate}`,
    range,
    "--",
    `${crate}/src`,
  );
}

// The committed files in a temporary folder. The crates reach outside their own folder (path
// dependencies, translations, sounds, fixtures), so cargo-mutants' own copy of one crate would not
// build, and mutating the checkout itself could leave a mutant behind.
function stageRepository() {
  const stage = mkdtempSync(join(tmpdir(), "en-croissant-mutants-"));
  for (const file of git("ls-files", "-z").split("\0").filter(existsSync)) {
    mkdirSync(dirname(join(stage, file)), { recursive: true });
    cpSync(file, join(stage, file), { verbatimSymlinks: true });
  }
  return stage;
}

// One crate's counts and survivors, or null if cargo-mutants could not test it.
function mutateCrate(stage, crate, diff) {
  const part = (process.env.MUTATION_SHARD || "all").replace("/", "-of-");
  const out = resolve("reports/mutation", `${basename(crate)}-${part}`);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  const patch = join(out, "changes.diff");
  writeFileSync(patch, diff);
  const shard = process.env.MUTATION_SHARD ? ["--shard", process.env.MUTATION_SHARD] : [];
  const args = ["mutants", "--dir", join(stage, crate), "--in-place", "--all-features"];
  const target = process.env.CARGO_TARGET_DIR ?? "apps/ec-gpui/target/mutants";
  const r = spawnSync(
    "cargo",
    [...args, "-C=--locked", "--no-shuffle", "--in-diff", patch, "--output", out, ...shard],
    { stdio: "inherit", env: { ...process.env, CARGO_TARGET_DIR: resolve(target) } },
  );
  if (!CARGO_MUTANTS_TESTED.has(r.status)) return null;
  const outcomes = join(out, "mutants.out", "outcomes.json");
  // Without a mutant in the changed lines, cargo-mutants succeeds and writes no outcomes.
  if (!existsSync(outcomes)) return { killed: 0, survived: 0, survivors: [] };
  const { killed, survived } = rustCounts(JSON.parse(readFileSync(outcomes, "utf8")));
  const survivors = readMissed(join(out, "mutants.out")).map((l) => `  ${crate}/${l.trim()}`);
  return { killed, survived, survivors };
}

function mutateChanged(base, only) {
  const changed = (only.length ? only : crates())
    .map((crate) => ({ crate, diff: crateDiff(base, crate) }))
    .filter(({ diff }) => diff.trim());
  const counts = { killed: 0, survived: 0 };
  const survivors = [];
  const broken = [];
  const stage = stageRepository();
  try {
    for (const { crate, diff } of changed) {
      const result = mutateCrate(stage, crate, diff);
      if (!result) broken.push(crate);
      counts.killed += result?.killed ?? 0;
      counts.survived += result?.survived ?? 0;
      survivors.push(...(result?.survivors ?? []));
    }
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
  const result = { counts, survivors, broken };
  if (!process.env.MUTATION_RESULT) return combinedVerdict([result]);
  writeFileSync(process.env.MUTATION_RESULT, JSON.stringify(result, null, 2));
  return broken.length ? 1 : 0;
}

// Parts are judged together: a single survivor could fail a small part on its own.
export function combineResults(results) {
  const counts = { killed: 0, survived: 0 };
  for (const r of results) for (const key of Object.keys(counts)) counts[key] += r.counts[key];
  return {
    counts,
    survivors: results.flatMap((r) => r.survivors),
    broken: results.flatMap((r) => r.broken),
  };
}

function combinedVerdict(results) {
  const { counts, survivors, broken } = combineResults(results);
  if (broken.length)
    report(["### Mutation", `Mutants not tested, see the log: ${broken.join(", ")}`]);
  return Math.max(verdict(counts, survivors), broken.length ? 1 : 0);
}

function verdict(counts, survivors) {
  const s = score(counts);
  const t = threshold();
  report([
    "### Mutation",
    `Score on changed code: ${s.toFixed(1)}% (gate ${t}%) — killed ${counts.killed}, survived ${counts.survived}`,
    ...(survivors.length ? ["", "Surviving mutants:", ...survivors] : []),
  ]);
  return s >= t ? 0 : 1;
}

function main([command, first, ...rest]) {
  if (command === "changed" && first) return mutateChanged(first, rest);
  if (command === "combine" && first)
    return combinedVerdict([first, ...rest].map((f) => JSON.parse(readFileSync(f, "utf8"))));
  console.error("usage: mutation.mjs changed <base-sha> [<crate-dir>...] | combine <file>...");
  return 2;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href)
  process.exitCode = main(process.argv.slice(2));

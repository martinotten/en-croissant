#!/usr/bin/env node
// Mutation testing of the changed code only.
//   node scripts/quality/mutation.mjs ts   <base-sha>   Stryker on changed line ranges of src/**/*.ts(x)
//   node scripts/quality/mutation.mjs rust <base-sha>   cargo-mutants --in-diff on src-tauri/src
//   node scripts/quality/mutation.mjs gpui <base-sha> [<crate-dir>...]
//                                                       cargo-mutants --in-diff on the native app and
//                                                       the shared crates (default: all of them).
//                                                       MUTATION_SHARD=k/n runs one part of n;
//                                                       MUTATION_RESULT=<file> saves the counts
//                                                       there instead of applying the gate.
//   node scripts/quality/mutation.mjs combine <file>... applies the gate to saved counts
// The mutation score (killed / (killed + survived + no coverage)) must reach
// quality/config.json thresholds.mutation.<area>. See quality/README.md.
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
import { changedLines, isSource } from "./diff-coverage.mjs";
import { gpuiCrates } from "./metrics.mjs";

// Fixed prefixes so diff.noprefix / diff.mnemonicPrefix in the user's git config don't change paths.
export const DIFF_PREFIX = ["--src-prefix=a/", "--dst-prefix=b/"];

const git = (...args) => execFileSync("git", args, { encoding: "utf8", maxBuffer: 1 << 28 });

// Set of line numbers -> contiguous "a-b" ranges.
export function ranges(lines) {
  const sorted = [...lines].sort((a, b) => a - b);
  const out = [];
  for (const n of sorted) {
    const last = out.at(-1);
    if (last && n === last[1] + 1) last[1] = n;
    else out.push([n, n]);
  }
  return out.map(([a, b]) => `${a}-${b}`);
}

export function score({ killed, survived, noCoverage }) {
  const total = killed + survived + noCoverage;
  return total ? (100 * killed) / total : 100;
}

function report(lines) {
  console.log(lines.join("\n"));
  if (process.env.GITHUB_STEP_SUMMARY)
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${lines.join("\n")}\n`);
}

function threshold(area) {
  return JSON.parse(readFileSync("quality/config.json", "utf8")).thresholds.mutation[
    area === "ts" ? "ts" : "rust"
  ];
}

function tsTargets(base) {
  const diff = git("diff", "-U0", "--no-color", ...DIFF_PREFIX, `${base}...HEAD`, "--", "src");
  const mutate = [];
  for (const [file, lines] of changedLines(diff))
    if (isSource(file) && /\.tsx?$/.test(file))
      mutate.push(...ranges(lines).map((r) => `${file}:${r}`));
  return mutate;
}

const STRYKER_STATUS = {
  Killed: "killed",
  Timeout: "killed",
  Survived: "survived",
  NoCoverage: "noCoverage",
};

export function tallyStryker(result) {
  const counts = { killed: 0, survived: 0, noCoverage: 0 };
  const survivors = [];
  for (const [file, { mutants }] of Object.entries(result.files))
    for (const m of mutants) {
      const kind = STRYKER_STATUS[m.status];
      if (kind) counts[kind]++;
      if (kind && kind !== "killed")
        survivors.push(`  ${file}:${m.location.start.line} ${m.mutatorName} (${m.status})`);
    }
  return { counts, survivors };
}

function mutateTs(base) {
  const mutate = tsTargets(base);
  if (!mutate.length) {
    report(["### Mutation (ts)", "No changed TypeScript source lines."]);
    return 0;
  }
  const config = {
    ...JSON.parse(readFileSync("stryker.config.json", "utf8")),
    mutate,
    reporters: ["clear-text", "json"],
    jsonReporter: { fileName: "reports/mutation/diff.json" },
    thresholds: { high: 100, low: threshold("ts"), break: null },
    incremental: false,
  };
  mkdirSync("reports/mutation", { recursive: true });
  writeFileSync("reports/mutation/stryker.diff.json", JSON.stringify(config, null, 2));
  const r = spawnSync("pnpm", ["exec", "stryker", "run", "reports/mutation/stryker.diff.json"], {
    stdio: "inherit",
  });
  if (r.status !== 0) return r.status ?? 1;
  const { counts, survivors } = tallyStryker(
    JSON.parse(readFileSync("reports/mutation/diff.json", "utf8")),
  );
  return verdict("ts", counts, survivors);
}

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
  return { killed: result.caught + (result.timeout ?? 0), survived: result.missed, noCoverage: 0 };
}

function mutateRust(base) {
  const diff = git(
    "diff",
    "--no-color",
    ...DIFF_PREFIX,
    "--relative=src-tauri",
    `${base}...HEAD`,
    "--",
    "src-tauri/src",
  );
  if (!diff.trim()) {
    report(["### Mutation (rust)", "No changed Rust source lines."]);
    return 0;
  }
  mkdirSync("reports/mutation", { recursive: true });
  const patch = resolve("reports/mutation/rust.diff");
  writeFileSync(patch, diff);
  const out = resolve("reports/mutation/rust");
  const r = spawnSync(
    process.execPath,
    ["scripts/mutate-rust.mjs", "--in-diff", patch, "--no-shuffle"],
    {
      stdio: "inherit",
      env: { ...process.env, CARGO_MUTANTS_OUTPUT: out },
    },
  );
  const outcomes = join(out, "mutants.out", "outcomes.json");
  if (!CARGO_MUTANTS_TESTED.has(r.status) || !existsSync(outcomes)) {
    report([
      "### Mutation (rust)",
      `cargo mutants did not test the mutants (exit ${r.status}); see its log above.`,
    ]);
    return 1;
  }
  const result = JSON.parse(readFileSync(outcomes, "utf8"));
  const counts = rustCounts(result);
  if (counts.killed + counts.survived === 0) {
    report(["### Mutation (rust)", "No viable mutants in the changed lines."]);
    return 0;
  }
  return verdict("rust", counts, readMissed(join(out, "mutants.out")));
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

function mutateGpui(base, only) {
  const changed = (only.length ? only : gpuiCrates())
    .map((crate) => ({ crate, diff: crateDiff(base, crate) }))
    .filter(({ diff }) => diff.trim());
  const counts = { killed: 0, survived: 0, noCoverage: 0 };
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
  if (!process.env.MUTATION_RESULT) return gpuiVerdict([result]);
  writeFileSync(process.env.MUTATION_RESULT, JSON.stringify(result, null, 2));
  return broken.length ? 1 : 0;
}

// Parts are judged together: a single survivor could fail a small part on its own.
export function combineResults(results) {
  const counts = { killed: 0, survived: 0, noCoverage: 0 };
  for (const r of results) for (const key of Object.keys(counts)) counts[key] += r.counts[key];
  return {
    counts,
    survivors: results.flatMap((r) => r.survivors),
    broken: results.flatMap((r) => r.broken),
  };
}

function gpuiVerdict(results) {
  const { counts, survivors, broken } = combineResults(results);
  if (broken.length)
    report(["### Mutation (gpui)", `Mutants not tested, see the log: ${broken.join(", ")}`]);
  return Math.max(verdict("gpui", counts, survivors), broken.length ? 1 : 0);
}

function verdict(area, counts, survivors) {
  const s = score(counts);
  const t = threshold(area);
  report([
    `### Mutation (${area})`,
    `Score on changed code: ${s.toFixed(1)}% (gate ${t}%) — killed ${counts.killed}, survived ${counts.survived}, no coverage ${counts.noCoverage}`,
    ...(survivors.length ? ["", "Surviving mutants:", ...survivors] : []),
  ]);
  return s >= t ? 0 : 1;
}

function main([area, base, ...crates]) {
  if (area === "combine" && base)
    return gpuiVerdict([base, ...crates].map((f) => JSON.parse(readFileSync(f, "utf8"))));
  const run = { ts: mutateTs, rust: mutateRust, gpui: mutateGpui }[area];
  if (!base || !run) {
    console.error(
      "usage: mutation.mjs <ts|rust|gpui> <base-sha> [<crate-dir>...] | combine <file>...",
    );
    return 2;
  }
  return run(base, crates);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href)
  process.exitCode = main(process.argv.slice(2));

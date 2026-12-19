#!/usr/bin/env node
// Mutation testing of the changed code only.
//   node scripts/quality/mutation.mjs ts   <base-sha>   Stryker on changed line ranges of src/**/*.ts(x)
//   node scripts/quality/mutation.mjs rust <base-sha>   cargo-mutants --in-diff on src-tauri/src
// The mutation score (killed / (killed + survived + no coverage)) must reach
// quality/config.json thresholds.mutation.<area>. See quality/README.md.
import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { changedLines, isSource } from "./diff-coverage.mjs";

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
  return JSON.parse(readFileSync("quality/config.json", "utf8")).thresholds.mutation[area];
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

function main([area, base]) {
  if (!base || !["ts", "rust"].includes(area)) {
    console.error("usage: mutation.mjs <ts|rust> <base-sha>");
    return 2;
  }
  return area === "ts" ? mutateTs(base) : mutateRust(base);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href)
  process.exitCode = main(process.argv.slice(2));

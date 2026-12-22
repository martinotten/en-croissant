import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "vitest";
import {
  findDuplication,
  parseClippyJson,
  parseLlvmCovSummary,
  parseOxlintJson,
  parseTscOutput,
  parseVitestSummary,
  scanSuppressions,
} from "./metrics.mjs";
import {
  applyRenames,
  compare,
  loosenedBaseline,
  loosenedClippyToml,
  loosenedConfig,
  loosenedOxlint,
  parseSimpleToml,
  tighten,
} from "./ratchet.mjs";
import { changedLines, diffCoverage, isGpuiSource, isSource, parseLcov } from "./diff-coverage.mjs";

const FIXTURE = "scripts/quality/fixtures/violations.ts";
const config = JSON.parse(readFileSync("quality/config.json", "utf8"));

// --- every rule fires on its fixture -------------------------------------------------------------

test("structural oxlint rules fire on the fixture", () => {
  const r = spawnSync(
    "pnpm",
    ["exec", "oxlint", "-c", "quality/oxlintrc.json", "--no-ignore", "-f", "json", FIXTURE],
    { encoding: "utf8" },
  );
  const found = parseOxlintJson(r.stdout)[FIXTURE];
  assert.ok(found, `no oxlint findings for ${FIXTURE}`);
  const codes = new Set(Object.keys(found));
  for (const rule of [
    "eslint(complexity)",
    "eslint(max-depth)",
    "eslint(max-params)",
    "eslint(max-lines-per-function)",
    "typescript(no-explicit-any)",
    "typescript(ban-ts-comment)",
  ])
    assert.ok(codes.has(rule), `${rule} did not fire; got ${[...codes].join(", ")}`);
}, 60_000);

test("strict tsc flags fire on the fixture", () => {
  const flags = config.tsStrictFlags.map((f) => `--${f}`);
  const r = spawnSync(
    "pnpm",
    [
      "exec",
      "tsc",
      "--ignoreConfig",
      "--noEmit",
      "--strict",
      "--skipLibCheck",
      "--target",
      "es2022",
      ...flags,
      FIXTURE,
    ],
    { encoding: "utf8" },
  );
  const found = parseTscOutput(r.stdout)[FIXTURE];
  assert.ok(found, `no tsc errors for ${FIXTURE}`);
  const codes = new Set(Object.keys(found));
  // TS2532 noUncheckedIndexedAccess, TS6133 noUnused*, TS7030 noImplicitReturns
  for (const code of ["TS2532", "TS6133", "TS7030"])
    assert.ok(codes.has(code), `${code} missing; got ${[...codes].join(", ")}`);
}, 60_000);

test("suppressions without a reason are counted, with a reason they are listed", () => {
  assert.equal(scanSuppressions(FIXTURE, readFileSync(FIXTURE, "utf8"), "ts").unjustified, 1);
  const ts = [
    "// oxlint-disable-next-line no-console",
    "// oxlint-disable-next-line no-console -- startup banner is intentional",
    "// @ts-expect-error",
    "// @ts-expect-error the generated type lacks this optional field",
    "// Stryker disable next-line all",
    "// Stryker disable next-line all: equivalent mutant, both branches log",
    'const s = "eslint-disable is only text here";',
  ].join("\n");
  const r = scanSuppressions("a.ts", ts, "ts");
  assert.equal(r.unjustified, 3);
  assert.deepEqual(r.justified, ["a.ts:2", "a.ts:4", "a.ts:6"]);

  const rs = scanSuppressions(
    "x.rs",
    readFileSync("scripts/quality/fixtures/violations.rs", "utf8"),
    "rust",
  );
  assert.equal(rs.unjustified, 1);
  assert.equal(rs.justified.length, 2); // one-line and wrapped #[allow(..., reason)]
});

test("duplicated blocks are found in both files", () => {
  const block = Array.from(
    { length: 12 },
    (_, i) => `    const value${i} = computeSomethingLong(${i}, "argument");`,
  ).join("\n");
  const out = findDuplication([
    { file: "a.ts", text: `function a() {\n${block}\n}` },
    { file: "b.ts", text: `function b() {\n${block}\n}` },
    { file: "c.ts", text: "function c() { return 1; }" },
  ]);
  assert.ok(out["a.ts"]["duplicated-lines"] >= 10);
  assert.ok(out["b.ts"]["duplicated-lines"] >= 10);
  assert.equal(out["c.ts"], undefined);
});

// --- parsers -----------------------------------------------------------------------------------

test("clippy JSON is deduplicated across targets and limited to the crate", () => {
  const msg = (file, line) =>
    JSON.stringify({
      reason: "compiler-message",
      message: {
        level: "warning",
        code: { code: "clippy::unwrap_used" },
        spans: [{ is_primary: true, file_name: file, line_start: line, column_start: 1 }],
      },
    });
  const text = [
    msg("src/a.rs", 1),
    msg("src/a.rs", 1),
    msg("src/a.rs", 2),
    msg("/home/x/.cargo/dep.rs", 1),
    msg("../ec-domain/src/lib.rs", 1),
  ].join("\n");
  assert.deepEqual(parseClippyJson(text), { "src-tauri/src/a.rs": { "clippy::unwrap_used": 2 } });
  assert.deepEqual(parseClippyJson(text, "crates/ec-db/"), {
    "crates/ec-db/src/a.rs": { "clippy::unwrap_used": 2 },
  });
});

test("coverage summaries become percentages under file '*'", () => {
  const vitest = {
    total: Object.fromEntries(
      ["lines", "branches", "functions", "statements"].map((k) => [k, { pct: 12.345 }]),
    ),
  };
  assert.deepEqual(parseVitestSummary(JSON.stringify(vitest))["*"].lines, 12.35);
  const llvm = {
    data: [
      {
        totals: { lines: { percent: 50.011 }, functions: { percent: 1 }, regions: { percent: 2 } },
      },
    ],
  };
  assert.equal(parseLlvmCovSummary(JSON.stringify(llvm))["*"].lines, 50.01);
});

// --- ratchet -----------------------------------------------------------------------------------

test("a new violation, or one in a new file, is a regression", () => {
  const base = { oxlint: { "a.ts": { r: 2 } } };
  assert.equal(compare({ oxlint: { "a.ts": { r: 3 } } }, base).regressions.length, 1);
  assert.equal(
    compare({ oxlint: { "a.ts": { r: 2 }, "new.ts": { r: 1 } } }, base).regressions.length,
    1,
  );
  assert.equal(compare({ oxlint: { "a.ts": { r: 2 } } }, base).regressions.length, 0);
});

test("an improvement is stale until the baseline is tightened", () => {
  const base = { oxlint: { "a.ts": { r: 2 } }, "coverage-ts": { "*": { lines: 40 } } };
  const now = { oxlint: { "a.ts": { r: 1 } }, "coverage-ts": { "*": { lines: 45 } } };
  assert.equal(compare(now, base).stale.length, 2);
  const next = tighten(now, base);
  assert.deepEqual(compare(now, next), { regressions: [], stale: [] });
});

test("coverage may not drop beyond the tolerance and tighten never lowers it", () => {
  const base = { "coverage-ts": { "*": { lines: 40 } } };
  assert.equal(compare({ "coverage-ts": { "*": { lines: 39.95 } } }, base).regressions.length, 0);
  assert.equal(compare({ "coverage-ts": { "*": { lines: 39.8 } } }, base).regressions.length, 1);
  assert.equal(
    tighten({ "coverage-ts": { "*": { lines: 39.95 } } }, base)["coverage-ts"]["*"].lines,
    40,
  );
});

test("a looser baseline is detected, a renamed file keeps its allowance", () => {
  const before = { oxlint: { "old.ts": { r: 2 } }, "coverage-ts": { "*": { lines: 40 } } };
  assert.deepEqual(
    loosenedBaseline(before, {
      oxlint: { "old.ts": { r: 2 } },
      "coverage-ts": { "*": { lines: 40 } },
    }),
    [],
  );
  assert.equal(
    loosenedBaseline(before, {
      oxlint: { "old.ts": { r: 3 } },
      "coverage-ts": { "*": { lines: 40 } },
    }).length,
    1,
  );
  assert.equal(
    loosenedBaseline(before, { oxlint: {}, "coverage-ts": { "*": { lines: 39 } } }).length,
    1,
  );
  assert.equal(
    loosenedBaseline(before, {
      oxlint: { "new.ts": { r: 2 } },
      "coverage-ts": { "*": { lines: 40 } },
    }).length,
    1,
  );
  const renames = new Map([["old.ts", "new.ts"]]);
  assert.deepEqual(
    loosenedBaseline(
      before,
      { oxlint: { "new.ts": { r: 2 } }, "coverage-ts": { "*": { lines: 40 } } },
      renames,
    ),
    [],
  );
});

test("check reads the baseline under renamed paths, merged files add up", () => {
  const base = { oxlint: { "a.ts": { r: 2 }, "b.ts": { r: 1 }, "c.ts": { r: 4 } } };
  const renames = new Map([
    ["a.ts", "ab.ts"],
    ["b.ts", "ab.ts"],
  ]);
  assert.deepEqual(applyRenames(base, renames), {
    oxlint: { "ab.ts": { r: 3 }, "c.ts": { r: 4 } },
  });
});

test("gate configuration may only get stricter", () => {
  assert.deepEqual(loosenedConfig(config, structuredClone(config)), []);
  const lower = structuredClone(config);
  lower.thresholds.diffCoverage.lines -= 1;
  lower.tsStrictFlags.pop();
  lower.clippy.warn = lower.clippy.warn.slice(1);
  lower.duplication.window += 1;
  assert.equal(loosenedConfig(config, lower).length, 4);
  const higher = structuredClone(config);
  higher.thresholds.mutation.ts = 100;
  higher.clippy.warn.push("clippy::pedantic");
  assert.deepEqual(loosenedConfig(config, higher), []);
  const ignored = structuredClone(config);
  ignored.oxlintIgnore.push("src/**");
  assert.equal(loosenedConfig(config, ignored).length, 1);
  const fewer = structuredClone(config);
  fewer.oxlintIgnore.pop();
  assert.deepEqual(loosenedConfig(config, fewer), []);
});

test("oxlint rules may not be switched off or relaxed", () => {
  const ox = JSON.parse(readFileSync("quality/oxlintrc.json", "utf8"));
  assert.deepEqual(loosenedOxlint(ox, structuredClone(ox)), []);
  const off = structuredClone(ox);
  off.rules["eslint/eqeqeq"] = "off";
  off.rules["eslint/complexity"] = ["warn", { max: 20 }];
  off.categories.suspicious = "off";
  off.overrides.push({ files: ["src/**"], rules: { "eslint/radix": "off" } });
  assert.equal(loosenedOxlint(ox, off).length, 4);
  const narrower = structuredClone(ox);
  narrower.overrides[0].files = narrower.overrides[0].files.slice(1);
  assert.deepEqual(loosenedOxlint(ox, narrower), []);
  const wider = structuredClone(ox);
  wider.overrides[0].files.push("src/**");
  assert.ok(loosenedOxlint(ox, wider).length > 0);
});

test("oxlint structure and override options may not loosen the top-level rules", () => {
  const ox = JSON.parse(readFileSync("quality/oxlintrc.json", "utf8"));
  const ext = structuredClone(ox);
  ext.extends = ["../.oxlintrc.json"];
  ext.ignorePatterns = ["src/**"];
  assert.equal(loosenedOxlint(ox, ext).length, 2);
  const noPlugin = structuredClone(ox);
  noPlugin.plugins = ox.plugins.slice(1);
  assert.equal(loosenedOxlint(ox, noPlugin).length, 1);
  const lax = structuredClone(ox);
  lax.overrides.push({ files: ["src/**"], rules: { "eslint/complexity": ["warn", { max: 99 }] } });
  assert.equal(loosenedOxlint(ox, lax).length, 1);
  const tight = structuredClone(ox);
  tight.overrides.push({ files: ["src/**"], rules: { "eslint/complexity": ["warn", { max: 5 }] } });
  assert.deepEqual(loosenedOxlint(ox, tight), []);
});

test("the native app and the shared crates have the same clippy limits as src-tauri", () => {
  const read = (path) => parseSimpleToml(readFileSync(path, "utf8"));
  assert.deepEqual(
    loosenedClippyToml(read("src-tauri/clippy.toml"), read("quality/clippy.toml")),
    [],
  );
});

test("clippy.toml thresholds may only go down", () => {
  const before = parseSimpleToml(readFileSync("src-tauri/clippy.toml", "utf8"));
  assert.deepEqual(loosenedClippyToml(before, { ...before, "too-many-lines-threshold": 40 }), []);
  assert.equal(loosenedClippyToml(before, { ...before, "too-many-lines-threshold": 80 }).length, 1);
  assert.equal(loosenedClippyToml(before, { ...before, "allow-unwrap-in-tests": false }).length, 1);
  // A newly added key must be stricter than clippy's default; unknown keys and switches count.
  assert.deepEqual(loosenedClippyToml(before, { ...before, "max-struct-bools": 2 }), []);
  assert.equal(loosenedClippyToml(before, { ...before, "max-struct-bools": 9 }).length, 1);
  assert.equal(loosenedClippyToml(before, { ...before, "allow-print-in-tests": true }).length, 1);
});

// --- diff coverage -------------------------------------------------------------------------------

test("diff coverage counts only changed executable lines and merges lcov reports", () => {
  const unit = "SF:src/a.ts\nDA:1,1\nDA:2,0\nDA:3,0\nBRDA:2,0,0,1\nBRDA:2,0,1,0\nend_of_record\n";
  // The E2E transform numbers the same branches differently (block 7): matched by position.
  const e2e = "SF:src/a.ts\nDA:2,4\nBRDA:2,7,0,0\nBRDA:2,7,1,2\nend_of_record\n";
  const cov = parseLcov([unit, e2e]);
  const changed = changedLines(
    "diff --git a/src/a.ts b/src/a.ts\n+++ b/src/a.ts\n@@ -1,0 +2,3 @@\n",
  );
  assert.deepEqual([...changed.get("src/a.ts")], [2, 3, 4]);
  const r = diffCoverage(cov, changed);
  assert.deepEqual(r.lines, { covered: 1, total: 2 }); // line 4 is not executable
  assert.deepEqual(r.branches, { covered: 2, total: 2 });
  assert.deepEqual(r.uncovered, ["src/a.ts:3"]);
});

test("a changed file missing from every coverage report counts as uncovered", () => {
  const changed = changedLines("+++ b/src/new.ts\n@@ -0,0 +1,2 @@\n");
  const r = diffCoverage(parseLcov([]), changed, { isSource: () => true });
  assert.equal(r.missingFiles[0], "src/new.ts");
});

test("the gpui area covers the native app and the shared crates, and nothing else does", async () => {
  const { gpuiCrates } = await import("./metrics.mjs");
  assert.ok(gpuiCrates().includes("apps/ec-gpui"));
  assert.ok(gpuiCrates().includes("crates/ec-domain"));
  for (const file of ["apps/ec-gpui/src/pages/play.rs", "crates/ec-db/src/pool.rs"]) {
    assert.ok(isGpuiSource(file), file);
    assert.ok(!isSource(file), file);
  }
  for (const file of ["crates/ec-domain/tests/corpus.rs", "src-tauri/src/main.rs", "src/App.tsx"])
    assert.ok(!isGpuiSource(file), file);
});

// --- mutation ------------------------------------------------------------------------------------

test("changed lines become Stryker line ranges and the score ignores nothing but equivalents", async () => {
  const { ranges, score } = await import("./mutation.mjs");
  assert.deepEqual(ranges(new Set([3, 1, 2, 7, 9, 8])), ["1-3", "7-9"]);
  assert.equal(score({ killed: 19, survived: 1, noCoverage: 0 }), 95);
  assert.equal(score({ killed: 0, survived: 0, noCoverage: 0 }), 100);
  assert.equal(score({ killed: 9, survived: 0, noCoverage: 1 }), 90);
});

test("the parts of a mutation run are judged together", async () => {
  const { combineResults, score } = await import("./mutation.mjs");
  const part = (killed, survivors, broken = []) => ({
    counts: { killed, survived: survivors.length, noCoverage: 0 },
    survivors,
    broken,
  });
  const all = combineResults([part(9, ["a"]), part(30, []), part(0, [], ["crates/x"])]);
  assert.equal(score(all.counts), 97.5);
  assert.deepEqual([all.survivors, all.broken], [["a"], ["crates/x"]]);
});

test("cargo-mutants only counts as measured on its tested exit codes", async () => {
  const { CARGO_MUTANTS_TESTED, rustCounts } = await import("./mutation.mjs");
  assert.deepEqual(
    [0, 2, 3].map((c) => CARGO_MUTANTS_TESTED.has(c)),
    [true, true, true],
  );
  assert.deepEqual(
    [1, 4, 70].map((c) => CARGO_MUTANTS_TESTED.has(c)),
    [false, false, false],
  );
  assert.deepEqual(rustCounts({ caught: 8, missed: 1, timeout: 1 }), {
    killed: 9,
    survived: 1,
    noCoverage: 0,
  });
});

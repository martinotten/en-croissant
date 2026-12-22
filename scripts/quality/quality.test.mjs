// Run with: node --test scripts/quality/quality.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { crates, parseClippyJson, parseLlvmCovSummary, scanSuppressions } from "./metrics.mjs";
import {
  applyRenames,
  compare,
  loosenedBaseline,
  loosenedClippyToml,
  loosenedConfig,
  parseSimpleToml,
  tighten,
} from "./ratchet.mjs";
import { changedLines, diffCoverage, hasCode, isSource, parseLcov } from "./diff-coverage.mjs";
import { CARGO_MUTANTS_TESTED, combineResults, rustCounts, score } from "./mutation.mjs";

const config = JSON.parse(readFileSync("quality/config.json", "utf8"));

test("suppressions without a reason are counted, with a reason they are listed", () => {
  const file = "scripts/quality/fixtures/violations.rs";
  const found = scanSuppressions(file, readFileSync(file, "utf8"));
  assert.equal(found.unjustified, 1);
  assert.equal(found.justified.length, 2); // one-line and wrapped #[allow(..., reason)]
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
  assert.deepEqual(parseClippyJson(text, "crates/ec-db/"), {
    "crates/ec-db/src/a.rs": { "clippy::unwrap_used": 2 },
  });
});

test("coverage totals are rounded to two decimals", () => {
  const totals = {
    lines: { percent: 50.011 },
    functions: { percent: 1 },
    regions: { percent: 2 },
  };
  assert.deepEqual(parseLlvmCovSummary(JSON.stringify({ data: [{ totals }] })), {
    lines: 50.01,
    functions: 1,
    regions: 2,
  });
});

// --- ratchet -----------------------------------------------------------------------------------

test("a new violation, or one in a new file, is a regression", () => {
  const base = { clippy: { "a.rs": { r: 2 } } };
  assert.equal(compare({ clippy: { "a.rs": { r: 3 } } }, base).regressions.length, 1);
  assert.equal(
    compare({ clippy: { "a.rs": { r: 2 }, "new.rs": { r: 1 } } }, base).regressions.length,
    1,
  );
  assert.equal(compare({ clippy: { "a.rs": { r: 2 } } }, base).regressions.length, 0);
});

test("an improvement is stale until the baseline is tightened", () => {
  const base = { clippy: { "a.rs": { r: 2 } }, "coverage-rust": { "*": { lines: 40 } } };
  const now = { clippy: { "a.rs": { r: 1 } }, "coverage-rust": { "*": { lines: 45 } } };
  assert.equal(compare(now, base).stale.length, 2);
  const next = tighten(now, base);
  assert.deepEqual(compare(now, next), { regressions: [], stale: [] });
});

test("coverage may not drop beyond the tolerance and tighten never lowers it", () => {
  const base = { "coverage-rust": { "*": { lines: 40 } } };
  assert.equal(compare({ "coverage-rust": { "*": { lines: 39.95 } } }, base).regressions.length, 0);
  assert.equal(compare({ "coverage-rust": { "*": { lines: 39.8 } } }, base).regressions.length, 1);
  assert.equal(
    tighten({ "coverage-rust": { "*": { lines: 39.95 } } }, base)["coverage-rust"]["*"].lines,
    40,
  );
});

test("a looser baseline is detected, a renamed file keeps its allowance", () => {
  const before = { clippy: { "old.rs": { r: 2 } }, "coverage-rust": { "*": { lines: 40 } } };
  assert.deepEqual(
    loosenedBaseline(before, {
      clippy: { "old.rs": { r: 2 } },
      "coverage-rust": { "*": { lines: 40 } },
    }),
    [],
  );
  assert.equal(
    loosenedBaseline(before, {
      clippy: { "old.rs": { r: 3 } },
      "coverage-rust": { "*": { lines: 40 } },
    }).length,
    1,
  );
  assert.equal(
    loosenedBaseline(before, { clippy: {}, "coverage-rust": { "*": { lines: 39 } } }).length,
    1,
  );
  assert.equal(
    loosenedBaseline(before, {
      clippy: { "new.rs": { r: 2 } },
      "coverage-rust": { "*": { lines: 40 } },
    }).length,
    1,
  );
  const renames = new Map([["old.rs", "new.rs"]]);
  assert.deepEqual(
    loosenedBaseline(
      before,
      { clippy: { "new.rs": { r: 2 } }, "coverage-rust": { "*": { lines: 40 } } },
      renames,
    ),
    [],
  );
});

test("check reads the baseline under renamed paths, merged files add up", () => {
  const base = { clippy: { "a.rs": { r: 2 }, "b.rs": { r: 1 }, "c.rs": { r: 4 } } };
  const renames = new Map([
    ["a.rs", "ab.rs"],
    ["b.rs", "ab.rs"],
  ]);
  assert.deepEqual(applyRenames(base, renames), {
    clippy: { "ab.rs": { r: 3 }, "c.rs": { r: 4 } },
  });
});

test("gate configuration may only get stricter", () => {
  assert.deepEqual(loosenedConfig(config, structuredClone(config)), []);
  const lower = structuredClone(config);
  lower.thresholds.diffCoverage.lines -= 1;
  lower.thresholds.mutation.rust -= 1;
  lower.clippy.warn = lower.clippy.warn.slice(1);
  assert.equal(loosenedConfig(config, lower).length, 3);
  const higher = structuredClone(config);
  higher.thresholds.mutation.rust = 100;
  higher.clippy.warn.push("clippy::pedantic");
  assert.deepEqual(loosenedConfig(config, higher), []);
});

test("clippy.toml thresholds may only go down", () => {
  const before = parseSimpleToml(readFileSync("quality/clippy.toml", "utf8"));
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
  const unit = "SF:crates/x/src/a.rs\nDA:1,1\nDA:2,0\nDA:3,0\nBRDA:2,0,0,1\nBRDA:2,0,1,0\nend_of_record\n";
  // Another report may number the same branches differently (block 7): matched by position.
  const second = "SF:crates/x/src/a.rs\nDA:2,4\nBRDA:2,7,0,0\nBRDA:2,7,1,2\nend_of_record\n";
  const cov = parseLcov([unit, second]);
  const changed = changedLines(
    "diff --git a/crates/x/src/a.rs b/crates/x/src/a.rs\n+++ b/crates/x/src/a.rs\n@@ -1,0 +2,3 @@\n",
  );
  assert.deepEqual([...changed.get("crates/x/src/a.rs")], [2, 3, 4]);
  const r = diffCoverage(cov, changed);
  assert.deepEqual(r.lines, { covered: 1, total: 2 }); // line 4 is not executable
  assert.deepEqual(r.branches, { covered: 2, total: 2 });
  assert.deepEqual(r.uncovered, ["crates/x/src/a.rs:3"]);
});

test("a changed file missing from every coverage report counts as uncovered", () => {
  const changed = changedLines("+++ b/crates/x/src/new.rs\n@@ -0,0 +1,2 @@\n");
  const missing = (source) =>
    diffCoverage(parseLcov([]), changed, { read: () => source }).missingFiles;
  assert.deepEqual(missing("pub fn new() {}\n"), ["crates/x/src/new.rs"]);
  // Without executable code there is nothing to cover.
  assert.deepEqual(missing('pub const NAME: &str = "x";\n'), []);
});

test("only files without functions and macro calls have no code", () => {
  assert.ok(!hasCode("//! Which fn uses this? vec![]\npub const A: u8 = 1;\npub struct B;\n"));
  assert.ok(hasCode("pub const A: u8 = 1;\n  pub(crate) const fn b() -> u8 { 1 }\n"));
  assert.ok(hasCode("make_functions! { a, b }\n"));
});

test("the gates cover the native app and the shared crates, but not their tests", () => {
  assert.ok(crates().includes("apps/ec-gpui"));
  assert.ok(crates().includes("crates/ec-domain"));
  assert.ok(isSource("apps/ec-gpui/src/pages/play.rs"));
  assert.ok(isSource("crates/ec-db/src/pool.rs"));
  assert.ok(!isSource("crates/ec-domain/tests/corpus.rs"));
});

// --- mutation ------------------------------------------------------------------------------------

test("the score is the share of killed mutants", () => {
  assert.equal(score({ killed: 19, survived: 1 }), 95);
  assert.equal(score({ killed: 0, survived: 0 }), 100);
});

test("the parts of a mutation run are judged together", () => {
  const part = (killed, survivors, broken = []) => ({
    counts: { killed, survived: survivors.length },
    survivors,
    broken,
  });
  const all = combineResults([part(9, ["a"]), part(30, []), part(0, [], ["crates/x"])]);
  assert.equal(score(all.counts), 97.5);
  assert.deepEqual([all.survivors, all.broken], [["a"], ["crates/x"]]);
});

test("cargo-mutants only counts as measured on its tested exit codes", () => {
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
  });
});

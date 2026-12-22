// The ratchet: measured values may never be worse than the baseline, and the baseline (and the
// gate configuration) may never be loosened compared with the base commit. Pure functions only.
import { METRICS } from "./metrics.mjs";

export const COVERAGE_TOLERANCE = 0.1; // percentage points; llvm-cov rounding noise

function entries(values) {
  const out = new Map();
  for (const [metric, files] of Object.entries(values ?? {}))
    for (const [file, rules] of Object.entries(files))
      for (const [rule, n] of Object.entries(rules)) out.set(`${metric}\t${file}\t${rule}`, n);
  return out;
}

const split = (key) => key.split("\t");
const isMax = (metric) => (METRICS[metric]?.direction ?? "max") === "max";

// "regression", "stale" or null for one baseline entry.
function classify(metric, { now, base, tolerance }) {
  if (isMax(metric)) {
    const n = now ?? 0;
    const b = base ?? 0;
    if (n === b) return null;
    return n > b ? "regression" : "stale";
  }
  if (now === undefined) return null; // percentage not measured in this run
  if (now < base - tolerance) return "regression";
  return now > base + tolerance ? "stale" : null;
}

// Compare measured values with the committed baseline.
// regressions: worse than the baseline (fails). stale: better than the baseline (fails until
// `quality.mjs update` tightens it, so the gained ground can't be lost again later).
export function compare(measured, baseline, tolerance = COVERAGE_TOLERANCE) {
  const now = entries(measured);
  const base = entries(baseline);
  const result = { regressions: [], stale: [] };
  for (const key of new Set([...now.keys(), ...base.keys()])) {
    const [metric, file, rule] = split(key);
    const kind = classify(metric, { now: now.get(key), base: base.get(key) ?? 0, tolerance });
    if (!kind) continue;
    const item = { metric, file, rule, baseline: base.get(key) ?? 0, measured: now.get(key) ?? 0 };
    result[kind === "regression" ? "regressions" : "stale"].push(item);
  }
  return result;
}

function setDeep(obj, [metric, file, rule], value) {
  obj[metric] ??= {};
  obj[metric][file] ??= {};
  obj[metric][file][rule] = value;
}

// New baseline after a run without regressions: counts drop to the measured value, percentages
// only ever rise (a value within the tolerance below the baseline keeps the baseline).
export function tighten(measured, baseline) {
  const out = structuredClone(measured);
  const now = entries(measured);
  for (const [key, b] of entries(baseline)) {
    const [metric] = split(key);
    const n = now.get(key);
    if (!isMax(metric) && (n === undefined || n < b)) setDeep(out, split(key), b);
  }
  return sortDeep(out);
}

export function sortDeep(v) {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return v;
  return Object.fromEntries(
    Object.keys(v)
      .sort()
      .map((k) => [k, sortDeep(v[k])]),
  );
}

// Baseline entries at the base commit, with files renamed to their new paths. Counts of two
// files merged into one by renames add up.
function renamed(before, renames) {
  const out = new Map();
  for (const [key, n] of entries(before)) {
    const [metric, file, rule] = split(key);
    const k = `${metric}\t${renames.get(file) ?? file}\t${rule}`;
    out.set(k, isMax(metric) ? (out.get(k) ?? 0) + n : n);
  }
  return out;
}

// Baseline values with renamed files moved to their new path (see `renamed`).
export function applyRenames(values, renames) {
  const out = {};
  for (const [key, n] of renamed(values, renames)) setDeep(out, split(key), n);
  return out;
}

const looser = (metric, after, before) =>
  isMax(metric) ? after > (before ?? 0) : before !== undefined && after < before;

// Baseline at the base commit vs. baseline in the change. `renames` maps old path -> new path so a
// moved file keeps its allowance under the new name.
export function loosenedBaseline(before, after, renames = new Map()) {
  const old = renamed(before, renames);
  const now = entries(after);
  const out = [];
  for (const [key, n] of now) {
    const [metric, file, rule] = split(key);
    if (looser(metric, n, old.get(key)))
      out.push({ metric, file, rule, before: old.get(key) ?? 0, after: n });
  }
  for (const [key, b] of old) {
    const [metric, file, rule] = split(key);
    if (!isMax(metric) && !now.has(key))
      out.push({ metric, file, rule, before: b, after: "removed" });
  }
  return out;
}

// Gate configuration (quality/config.json): every field has a direction of strictness.
const STRICTER = {
  "thresholds.diffCoverage.lines": "higher",
  "thresholds.diffCoverage.branches": "higher",
  "thresholds.mutation.rust": "higher",
  "clippy.warn": "superset",
};

const get = (obj, path) => path.split(".").reduce((o, k) => o?.[k], obj);

function weaker(how, before, after) {
  if (how === "superset") return !Array.isArray(after) || before.some((x) => !after.includes(x));
  if (typeof after !== "number") return true;
  return how === "higher" ? after < before : after > before;
}

export function loosenedConfig(before, after) {
  const out = [];
  for (const [path, how] of Object.entries(STRICTER)) {
    const b = get(before, path);
    const a = get(after, path);
    if (b !== undefined && weaker(how, b, a))
      out.push({ setting: path, before: b, after: a ?? "removed" });
  }
  return out;
}

// quality/clippy.toml: numeric thresholds may only go down, boolean settings may not change.
export function parseSimpleToml(text) {
  const out = {};
  for (const line of text.split("\n")) {
    const m = line.match(/^\s*([\w-]+)\s*=\s*(.+?)\s*(#.*)?$/);
    if (m) out[m[1]] = parseTomlValue(m[2]);
  }
  return out;
}

function parseTomlValue(v) {
  if (v === "true" || v === "false") return v === "true";
  return Number.isNaN(Number(v)) ? v : Number(v);
}

// Clippy's defaults for the thresholds a new key may set (lower is stricter). Any other new key,
// including every allow-* switch, counts as loosening until it is added here deliberately.
const CLIPPY_DEFAULTS = {
  "cognitive-complexity-threshold": 25,
  "too-many-lines-threshold": 100,
  "too-many-arguments-threshold": 7,
  "type-complexity-threshold": 250,
  "excessive-nesting-threshold": Infinity,
  "max-fn-params-bools": 3,
  "max-struct-bools": 3,
  "large-error-threshold": 128,
};

const clippyLooser = (b, a) =>
  typeof b === "number" ? !(typeof a === "number" && a <= b) : a !== b;

export function loosenedClippyToml(before, after) {
  const changed = Object.entries(before)
    .filter(([k, b]) => clippyLooser(b, after[k]))
    .map(([k, b]) => ({ setting: `clippy.toml ${k}`, before: b, after: after[k] ?? "removed" }));
  const added = Object.entries(after)
    .filter(([k, a]) => !(k in before) && clippyLooser(CLIPPY_DEFAULTS[k], a))
    .map(([k, a]) => ({ setting: `clippy.toml ${k}`, before: "not set", after: a }));
  return [...changed, ...added];
}

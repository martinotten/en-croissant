// Quality metrics, collected per file and rule so the ratchet can compare them with the baseline.
// The parsers are pure (unit-tested in quality.test.mjs); the collectors run the tools.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";

// direction "max": a count of violations, may only go down. "min": a percentage, may only go up.
export const METRICS = {
  oxlint: { area: "ts", direction: "max" },
  "tsc-strict": { area: "ts", direction: "max" },
  suppressions: { area: "ts", direction: "max" },
  duplication: { area: "ts", direction: "max" },
  "coverage-ts": { area: "ts", direction: "min" },
  clippy: { area: "rust", direction: "max" },
  "rust-suppressions": { area: "rust", direction: "max" },
  "coverage-rust": { area: "rust", direction: "min" },
};

// ts: the React app. rust: the Tauri app (src-tauri). gpui: the native app and the shared crates;
// it uses the same metrics as rust, in a baseline of its own.
export const AREAS = ["ts", "rust", "gpui"];

// The native app and every shared crate. There is no Cargo workspace, so each is measured alone.
export const gpuiCrates = () => [
  "apps/ec-gpui",
  ...readdirSync("crates")
    .filter((name) => existsSync(`crates/${name}/Cargo.toml`))
    .sort()
    .map((name) => `crates/${name}`),
];
export const GPUI_COVERAGE = "coverage/gpui";

const TS_ROOTS = ["src", "e2e", "scripts"];
const TS_EXT = /\.(ts|tsx|mjs|js)$/;
const TS_EXCLUDE =
  /(^|\/)(node_modules|fixtures)\/|^src\/bindings\/generated\.ts$|^src\/routeTree\.gen\.ts$/;

function bump(counts, file, rule) {
  counts[file] ??= {};
  counts[file][rule] = (counts[file][rule] ?? 0) + 1;
}

export function parseOxlintJson(text) {
  const counts = {};
  for (const d of JSON.parse(text).diagnostics ?? []) bump(counts, d.filename, d.code);
  return counts;
}

export function parseTscOutput(text) {
  const counts = {};
  for (const m of text.matchAll(/^(.+?)\(\d+,\d+\): error (TS\d+):/gm)) bump(counts, m[1], m[2]);
  return counts;
}

// A suppression is justified when it carries a reason:
//   // oxlint-disable-next-line rule -- reason      // @ts-expect-error reason
//   // Stryker disable next-line all: reason        // v8 ignore next -- reason
//   #[allow(clippy::x, reason = "...")]             #[expect(clippy::x, reason = "...")]
const TS_SUPPRESSION =
  /(?:eslint|oxlint)-disable(?:-next-line|-line)?|@ts-(?:ignore|expect-error|nocheck)|Stryker disable|(?:v8|c8|istanbul) ignore/;
const RUST_SUPPRESSION = /#!?\[(?:allow|expect)\(|#\[mutants::skip\]/;

export function tsSuppressionJustified(line) {
  const m = line.match(TS_SUPPRESSION);
  if (!m) return true;
  const rest = line.slice(m.index + m[0].length);
  if (m[0].startsWith("@ts-")) return /^\s*[-:]?\s*\w.{8,}/.test(rest);
  if (m[0] === "Stryker disable") return /:\s*\S.{8,}/.test(rest);
  return /\s--\s+\S.{8,}/.test(rest);
}

// The whole attribute starting at line i: rustfmt wraps long ones over several lines.
function rustAttribute(lines, i) {
  const end = lines.findIndex((l, j) => j >= i && l.includes(")]"));
  return lines.slice(i, end < 0 ? i + 1 : Math.min(end, i + 20) + 1).join(" ");
}

function rustSuppressionJustified(lines, i) {
  if (/#\[mutants::skip\]/.test(lines[i])) return /\/\/\s*\S.{8,}/.test(lines[i - 1] ?? "");
  return /reason\s*=\s*"[^"]{8,}"/.test(rustAttribute(lines, i));
}

// Only comments suppress in TS; the same words in code or a string literal (this scanner) do not.
function isSuppression(line, kind) {
  const pattern = kind === "rust" ? RUST_SUPPRESSION : TS_SUPPRESSION;
  if (!pattern.test(line)) return false;
  const before = line.slice(0, line.search(pattern));
  return kind === "rust" ? !/\/\//.test(before) : /\/\/|\/\*|^\s*\*/.test(before);
}

export function scanSuppressions(file, text, kind) {
  const found = { unjustified: 0, justified: [] };
  const lines = text.split("\n");
  lines.forEach((line, i) => {
    if (!isSuppression(line, kind)) return;
    const ok = kind === "rust" ? rustSuppressionJustified(lines, i) : tsSuppressionJustified(line);
    if (ok) found.justified.push(`${file}:${i + 1}`);
    else found.unjustified++;
  });
  return found;
}

// Duplicated code: every window of `window` consecutive normalized lines that also appears
// elsewhere. The count per file is the number of its lines inside such windows.
const normalize = (l) => l.trim().replace(/\s+/g, " ");
const IGNORED_LINE = /^(\/\/|\*|\/\*|import |} from |export \{)/;

function codeLines(text) {
  return text
    .split("\n")
    .map((l, i) => ({ t: normalize(l), n: i }))
    .filter((l) => l.t && !IGNORED_LINE.test(l.t));
}

// hash of each window -> where it occurs
function windows(files, { window, minChars }) {
  const seen = new Map();
  for (const { file, text } of files) {
    const code = codeLines(text);
    for (let i = 0; i + window <= code.length; i++) {
      const chunk = code
        .slice(i, i + window)
        .map((l) => l.t)
        .join("\n");
      if (chunk.length < minChars) continue;
      const h = createHash("sha1").update(chunk).digest("hex");
      if (!seen.has(h)) seen.set(h, []);
      seen.get(h).push({ file, from: code[i].n, to: code[i + window - 1].n });
    }
  }
  return seen;
}

export function findDuplication(files, { window = 10, minChars = 200 } = {}) {
  const dupLines = new Map();
  for (const hits of windows(files, { window, minChars }).values()) {
    if (hits.length < 2) continue;
    for (const { file, from, to } of hits) {
      if (!dupLines.has(file)) dupLines.set(file, new Set());
      for (let n = from; n <= to; n++) dupLines.get(file).add(n);
    }
  }
  const out = {};
  for (const [file, set] of dupLines) out[file] = { "duplicated-lines": set.size };
  return out;
}

// One clippy warning from a `--message-format=json` line, or null.
function clippyWarning(line) {
  if (!line.startsWith("{")) return null;
  const msg = JSON.parse(line);
  const m = msg.reason === "compiler-message" ? msg.message : null;
  if (m?.level !== "warning" || !m.code?.code) return null;
  const span = m.spans.find((s) => s.is_primary) ?? m.spans[0];
  if (!span || /^(\/|\.\.)/.test(span.file_name)) return null; // dependencies and std
  return { code: m.code.code, file: span.file_name, at: `${span.line_start}:${span.column_start}` };
}

export function parseClippyJson(text, prefix = "src-tauri/") {
  const counts = {};
  const seen = new Set();
  for (const line of text.split("\n")) {
    const w = clippyWarning(line);
    const key = w && `${w.code}|${w.file}|${w.at}`;
    if (!w || seen.has(key)) continue; // --all-targets reports lib and test builds separately
    seen.add(key);
    bump(counts, prefix + w.file, w.code);
  }
  return counts;
}

const round = (n) => Math.round(n * 100) / 100;

export function parseVitestSummary(text) {
  const t = JSON.parse(text).total;
  return {
    "*": Object.fromEntries(
      ["lines", "branches", "functions", "statements"].map((k) => [k, round(t[k].pct)]),
    ),
  };
}

export function parseLlvmCovSummary(text) {
  const t = JSON.parse(text).data[0].totals;
  return {
    "*": {
      lines: round(t.lines.percent),
      functions: round(t.functions.percent),
      regions: round(t.regions.percent),
    },
  };
}

// --- collectors -------------------------------------------------------------------------------

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: "utf8", maxBuffer: 1 << 28, ...opts });
  if (r.error) throw r.error;
  return r;
}

export function listFiles(roots, ext, exclude) {
  const r = run("git", ["ls-files", "--cached", "--others", "--exclude-standard", ...roots]);
  return r.stdout.split("\n").filter((f) => f && ext.test(f) && !exclude.test(f) && existsSync(f));
}

export function collectTs(config, { coverageSummary = "coverage/coverage-summary.json" } = {}) {
  const values = {};
  const lint = run("pnpm", [
    "exec",
    "oxlint",
    "-c",
    "quality/oxlintrc.json",
    "--type-aware",
    "-f",
    "json",
    // Generated code and fixtures that must fail; the list lives in quality/config.json so the guard
    // sees it (oxlint's own ignorePatterns resolve against the config directory).
    ...config.oxlintIgnore.flatMap((p) => ["--ignore-pattern", p]),
    ...TS_ROOTS,
  ]);
  if (!lint.stdout.trim().startsWith("{")) throw new Error(`oxlint failed:\n${lint.stderr}`);
  values.oxlint = parseOxlintJson(lint.stdout);

  const flags = config.tsStrictFlags.map((f) => `--${f}`);
  const tsc = run("pnpm", ["exec", "tsc", "--noEmit", "-p", "tsconfig.json", ...flags]);
  values["tsc-strict"] = parseTscOutput(tsc.stdout);

  const files = listFiles(TS_ROOTS, TS_EXT, TS_EXCLUDE);
  values.suppressions = {};
  const justified = [];
  const sources = [];
  for (const file of files) {
    const text = readFileSync(file, "utf8");
    // The scanner's own docs and tests quote suppressions on purpose.
    const s = file.startsWith("scripts/quality/")
      ? { unjustified: 0, justified: [] }
      : scanSuppressions(file, text, "ts");
    if (s.unjustified) values.suppressions[file] = { unjustified: s.unjustified };
    justified.push(...s.justified);
    if (!/\.test\.tsx?$/.test(file)) sources.push({ file, text });
  }
  values.duplication = findDuplication(sources, config.duplication);

  if (!existsSync(coverageSummary))
    throw new Error(`${coverageSummary} missing: run vitest with coverage first`);
  values["coverage-ts"] = parseVitestSummary(readFileSync(coverageSummary, "utf8"));
  return { values, justified };
}

function clippyCounts(config, cwd, { args = [], env = {} } = {}) {
  const lints = config.clippy.warn.flatMap((l) => ["-W", l]);
  const r = run(
    "cargo",
    ["clippy", "--all-targets", "--locked", ...args, "--message-format=json", "--", ...lints],
    { cwd, env: { ...process.env, ...env } },
  );
  if (r.status !== 0) throw new Error(`cargo clippy failed in ${cwd}:\n${r.stderr.slice(-4000)}`);
  return parseClippyJson(r.stdout, `${cwd}/`);
}

function rustSuppressions(roots) {
  const counts = {};
  const justified = [];
  for (const file of listFiles(roots, /\.rs$/, /^$/)) {
    const s = scanSuppressions(file, readFileSync(file, "utf8"), "rust");
    if (s.unjustified) counts[file] = { unjustified: s.unjustified };
    justified.push(...s.justified);
  }
  return { counts, justified };
}

function llvmCovTotals(path) {
  if (!existsSync(path)) throw new Error(`${path} missing: measure the Rust coverage first`);
  return parseLlvmCovSummary(readFileSync(path, "utf8"));
}

export function collectRust(config, { llvmCovSummary = "coverage/rust/summary.json" } = {}) {
  const { counts, justified } = rustSuppressions(["src-tauri/src"]);
  const values = {
    clippy: clippyCounts(config, "src-tauri"),
    "rust-suppressions": counts,
    "coverage-rust": llvmCovTotals(llvmCovSummary),
  };
  return { values, justified };
}

// Coverage is kept per crate: one total would let a well-tested crate hide a loss in another.
export function collectGpui(config, { coverageDir = GPUI_COVERAGE } = {}) {
  const crates = gpuiCrates();
  const { counts, justified } = rustSuppressions(crates.map((c) => `${c}/src`));
  const values = { clippy: {}, "rust-suppressions": counts, "coverage-rust": {} };
  // The limits apply to this measurement only, not to the plain `cargo clippy -D warnings`.
  const options = { args: ["--all-features"], env: { CLIPPY_CONF_DIR: resolve("quality") } };
  for (const crate of crates) {
    const totals = llvmCovTotals(join(coverageDir, `${basename(crate)}.json`));
    values["coverage-rust"][crate] = totals["*"];
    Object.assign(values.clippy, clippyCounts(config, crate, options));
  }
  return { values, justified };
}

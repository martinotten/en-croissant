// Quality metrics, collected per file and rule so the ratchet can compare them with the baseline.
// The parsers are pure (unit-tested in quality.test.mjs); the collectors run the tools.
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";

// direction "max": a count of violations, may only go down. "min": a percentage, may only go up.
export const METRICS = {
  clippy: { direction: "max" },
  "rust-suppressions": { direction: "max" },
  "coverage-rust": { direction: "min" },
};

// The native app and every shared crate. There is no Cargo workspace, so each is measured alone.
export const crates = () => [
  "apps/ec-gpui",
  ...readdirSync("crates")
    .filter((name) => existsSync(`crates/${name}/Cargo.toml`))
    .sort()
    .map((name) => `crates/${name}`),
];
export const COVERAGE_DIR = "coverage/rust";

function bump(counts, file, rule) {
  counts[file] ??= {};
  counts[file][rule] = (counts[file][rule] ?? 0) + 1;
}

// A suppression is justified when it carries a reason:
//   #[allow(clippy::x, reason = "...")]             #[expect(clippy::x, reason = "...")]
const RUST_SUPPRESSION = /#!?\[(?:allow|expect)\(|#\[mutants::skip\]/;

// The whole attribute starting at line i: rustfmt wraps long ones over several lines.
function rustAttribute(lines, i) {
  const end = lines.findIndex((l, j) => j >= i && l.includes(")]"));
  return lines.slice(i, end < 0 ? i + 1 : Math.min(end, i + 20) + 1).join(" ");
}

function rustSuppressionJustified(lines, i) {
  if (/#\[mutants::skip\]/.test(lines[i])) return /\/\/\s*\S.{8,}/.test(lines[i - 1] ?? "");
  return /reason\s*=\s*"[^"]{8,}"/.test(rustAttribute(lines, i));
}

function isSuppression(line) {
  const at = line.search(RUST_SUPPRESSION);
  return at >= 0 && !line.slice(0, at).includes("//");
}

export function scanSuppressions(file, text) {
  const found = { unjustified: 0, justified: [] };
  const lines = text.split("\n");
  lines.forEach((line, i) => {
    if (!isSuppression(line)) return;
    if (rustSuppressionJustified(lines, i)) found.justified.push(`${file}:${i + 1}`);
    else found.unjustified++;
  });
  return found;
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

export function parseClippyJson(text, prefix) {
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

export function parseLlvmCovSummary(text) {
  const t = JSON.parse(text).data[0].totals;
  return {
    lines: round(t.lines.percent),
    functions: round(t.functions.percent),
    regions: round(t.regions.percent),
  };
}

// --- collectors -------------------------------------------------------------------------------

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: "utf8", maxBuffer: 1 << 28, ...opts });
  if (r.error) throw r.error;
  return r;
}

function listFiles(roots) {
  const r = run("git", ["ls-files", "--cached", "--others", "--exclude-standard", ...roots]);
  return r.stdout.split("\n").filter((f) => f.endsWith(".rs") && existsSync(f));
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
  for (const file of listFiles(roots)) {
    const s = scanSuppressions(file, readFileSync(file, "utf8"));
    if (s.unjustified) counts[file] = { unjustified: s.unjustified };
    justified.push(...s.justified);
  }
  return { counts, justified };
}

function llvmCovTotals(path) {
  if (!existsSync(path)) throw new Error(`${path} missing: measure the Rust coverage first`);
  return parseLlvmCovSummary(readFileSync(path, "utf8"));
}

// Coverage is kept per crate: one total would let a well-tested crate hide a loss in another.
export function collect(config, { coverageDir = COVERAGE_DIR } = {}) {
  const { counts, justified } = rustSuppressions(crates().map((c) => `${c}/src`));
  const values = { clippy: {}, "rust-suppressions": counts, "coverage-rust": {} };
  // The limits apply to this measurement only, not to the plain `cargo clippy -D warnings`.
  const options = { args: ["--all-features"], env: { CLIPPY_CONF_DIR: resolve("quality") } };
  for (const crate of crates()) {
    values["coverage-rust"][crate] = llvmCovTotals(join(coverageDir, `${basename(crate)}.json`));
    Object.assign(values.clippy, clippyCounts(config, crate, options));
  }
  return { values, justified };
}

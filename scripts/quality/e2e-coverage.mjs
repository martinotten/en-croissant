#!/usr/bin/env node
// Converts the raw Chromium V8 coverage written by e2e/fixtures.ts (E2E_COVERAGE=1) into lcov.
//   node scripts/quality/e2e-coverage.mjs [raw-dir] [out-file]
// Vite serves each module transformed with an inline source map; ast-v8-to-istanbul maps the
// executed ranges back to the original lines. A line counts as covered if any test ran it.
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { convert } from "ast-v8-to-istanbul";
import { parseAstAsync } from "vite";

const [rawDir = "coverage/e2e-raw", outFile = "coverage/e2e-lcov.info"] = process.argv.slice(2);

function inlineSourceMap(code) {
  const m = code.match(
    /\/\/# sourceMappingURL=data:application\/json(?:;charset=[\w-]+)?;base64,([A-Za-z0-9+/=]+)\s*$/,
  );
  return m ? JSON.parse(Buffer.from(m[1], "base64").toString("utf8")) : undefined;
}

// file -> { lines: Map<line, hits>, branches: Map<"line,block,branch", hits> }
const files = new Map();
const astCache = new Map();

function record(file, data) {
  if (!files.has(file)) files.set(file, { lines: new Map(), branches: new Map() });
  const f = files.get(file);
  for (const [id, loc] of Object.entries(data.statementMap)) {
    const line = loc.start.line;
    f.lines.set(line, Math.max(f.lines.get(line) ?? 0, data.s[id]));
  }
  for (const [id, br] of Object.entries(data.branchMap)) {
    data.b[id].forEach((hits, i) => {
      const key = `${br.loc?.start.line ?? br.line},${id},${i}`;
      f.branches.set(key, Math.max(f.branches.get(key) ?? 0, hits));
    });
  }
}

async function main() {
  if (!existsSync(rawDir))
    throw new Error(`${rawDir} missing: run the E2E tests with E2E_COVERAGE=1`);
  for (const name of readdirSync(rawDir).filter((n) => n.endsWith(".json"))) {
    for (const entry of JSON.parse(readFileSync(join(rawDir, name), "utf8"))) {
      const file = new URL(entry.url).pathname.slice(1); // "src/…"
      const sourceMap = inlineSourceMap(entry.source);
      if (!sourceMap) continue;
      const hash = createHash("sha1").update(entry.source).digest("hex");
      if (!astCache.has(hash)) astCache.set(hash, parseAstAsync(entry.source));
      const map = await convert({
        ast: astCache.get(hash),
        code: entry.source,
        wrapperLength: 0,
        coverage: {
          scriptId: "0",
          url: pathToFileURL(resolve(file)).href,
          functions: entry.functions,
        },
        sourceMap: { ...sourceMap, sources: [resolve(file)] },
      });
      for (const data of Object.values(map)) record(file, data);
    }
  }
  const out = [];
  for (const [file, { lines, branches }] of [...files].sort(([a], [b]) => a.localeCompare(b))) {
    out.push(`SF:${file}`);
    for (const [n, hits] of [...lines].sort((a, b) => a[0] - b[0])) out.push(`DA:${n},${hits}`);
    for (const [key, hits] of branches) out.push(`BRDA:${key},${hits}`);
    out.push("end_of_record");
  }
  writeFileSync(outFile, `${out.join("\n")}\n`);
  console.log(`wrote ${outFile} (${files.size} files)`);
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});

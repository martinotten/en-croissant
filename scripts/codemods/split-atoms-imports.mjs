#!/usr/bin/env node
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { pathToFileURL } from "node:url";

const BARREL = "@/state/atoms";
const RECENT_FILES_ADAPTER = "@/adapters/session/recentFiles";
const RECENT_FILES_PORT = "@/application/recent-files/RecentFilesPort";

const EXPORT_RE =
  /^export\s+(?:const|let|function|class|type|interface|enum)\s+([A-Za-z_$][\w$]*)/gm;
const STMT_RE =
  /(?<indent>[ \t]*)(?<kind>import|export)\s+(?<typeKw>type\s+)?\{(?<body>[^}]*)\}\s*from\s*(?<quote>["'])(?:@|\.)\/state\/atoms\k<quote>\s*;?[ \t]*(?:\r?\n)?/g;
const DEFAULT_OR_NAMESPACE_RE =
  /\bimport\s+(?!type\s+\{|\{)[^;]*?from\s*["'](?:@|\.)\/state\/atoms["']/;
const SPEC_RE =
  /^(?<type>type\s+)?(?<name>[A-Za-z_$][\w$]*)(?:\s+as\s+(?<alias>[A-Za-z_$][\w$]*))?$/;

function* walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(p);
    else if (/\.(ts|tsx)$/.test(entry.name)) yield p;
  }
}

export function buildExportMap(atomsDir) {
  const map = new Map();
  for (const file of walk(atomsDir)) {
    if (!/\.ts$/.test(file)) continue;
    if (file.endsWith(`${sep}index.ts`) || file.endsWith("/index.ts")) continue;
    const rel = relative(atomsDir, file).replace(/\\/g, "/").replace(/\.ts$/, "");
    const specifier = `@/state/atoms/${rel}`;
    const source = readFileSync(file, "utf8");
    for (const match of source.matchAll(EXPORT_RE)) {
      const name = match[1];
      if (map.has(name)) {
        throw new Error(`Name "${name}" exported by both "${map.get(name)}" and "${specifier}"`);
      }
      map.set(name, specifier);
    }
  }
  map.set("addRecentFileAtom", RECENT_FILES_ADAPTER);
  map.set("recentFilesAtom", RECENT_FILES_ADAPTER);
  map.set("RecentFile", RECENT_FILES_PORT);
  return map;
}

function parseSpecifier(chunk, statement) {
  const trimmed = chunk.trim();
  if (!trimmed) return null;
  const m = SPEC_RE.exec(trimmed);
  if (!m) throw new Error(`Unparseable import specifier "${trimmed}" in statement: ${statement}`);
  return {
    name: m.groups.name,
    alias: m.groups.alias ?? null,
    type: Boolean(m.groups.type),
    raw: trimmed,
  };
}

function emitSpecifier(spec, statementHadType) {
  if (spec.name === "RecentFile") {
    const local = spec.alias ?? spec.name;
    return statementHadType ? `RecentFileRecord as ${local}` : `type RecentFileRecord as ${local}`;
  }
  const marker = !statementHadType && spec.type ? "type " : "";
  return marker + spec.name + (spec.alias ? ` as ${spec.alias}` : "");
}

function plainSpecifier(spec, statementHadType) {
  const marker = !statementHadType && spec.type ? "type " : "";
  return marker + spec.name + (spec.alias ? ` as ${spec.alias}` : "");
}

export function rewriteSource(source, exportMap, { only } = {}) {
  if (!(exportMap instanceof Map)) exportMap = new Map(Object.entries(exportMap));
  const bad = DEFAULT_OR_NAMESPACE_RE.exec(source);
  if (bad) {
    throw new Error(`Default or namespace import from "@/state/atoms" is not supported: ${bad[0]}`);
  }
  let out = "";
  let last = 0;
  for (const match of source.matchAll(STMT_RE)) {
    const { indent, kind, typeKw, body } = match.groups;
    const statement = match[0];
    const statementHadType = Boolean(typeKw);
    const specs = body
      .split(",")
      .map((c) => parseSpecifier(c, statement))
      .filter(Boolean);
    for (const spec of specs) {
      if (!exportMap.has(spec.name)) {
        throw new Error(`Unknown export "${spec.name}" from barrel in statement: ${statement}`);
      }
    }
    const onlySet = only ? new Set(only) : null;
    const moved = [];
    const kept = [];
    for (const spec of specs) {
      const target = exportMap.get(spec.name);
      if (!onlySet || onlySet.has(target)) moved.push({ spec, target });
      else kept.push(spec);
    }
    if (moved.length === 0) continue;
    const prefix = `${kind}${statementHadType ? " type" : ""}`;
    const groups = new Map();
    for (const { spec, target } of moved) {
      if (!groups.has(target)) groups.set(target, []);
      groups.get(target).push(spec);
    }
    let replacement = "";
    for (const target of [...groups.keys()].sort()) {
      const list = groups
        .get(target)
        .map((spec) => emitSpecifier(spec, statementHadType))
        .join(", ");
      replacement += `${indent}${prefix} { ${list} } from "${target}";\n`;
    }
    if (kept.length > 0) {
      replacement += `${indent}${prefix} { ${kept.map((s) => plainSpecifier(s, statementHadType)).join(", ")} } from "${BARREL}";\n`;
    }
    out += source.slice(last, match.index) + replacement;
    last = match.index + statement.length;
  }
  out += source.slice(last);
  return out;
}

function collectPaths(paths) {
  if (paths.length > 0) return paths;
  const results = [];
  const srcDir = "src";
  for (const file of walk(srcDir)) {
    const rel = relative(srcDir, file).replace(/\\/g, "/");
    if (rel === "state/atoms" || rel.startsWith("state/atoms/")) continue;
    if (rel === "state/tests" || rel.startsWith("state/tests/")) continue;
    if (/\.(ts|tsx)$/.test(file)) results.push(file);
  }
  return results.sort();
}

function convertOnly(short) {
  if (short === "recentFiles") return [RECENT_FILES_ADAPTER, RECENT_FILES_PORT];
  if (short.startsWith("@/")) return [short];
  return [`@/state/atoms/${short}`];
}

export function run(argv) {
  const args = [...argv];
  let only = null;
  let dryRun = false;
  const paths = [];
  while (args.length > 0) {
    const arg = args.shift();
    if (arg === "--only") {
      const value = args.shift();
      if (!value) throw new Error("--only requires a comma-separated value");
      only = value
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .flatMap(convertOnly);
    } else if (arg.startsWith("--only=")) {
      only = arg
        .slice("--only=".length)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .flatMap(convertOnly);
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag: ${arg}`);
    } else {
      paths.push(arg);
    }
  }
  const exportMap = buildExportMap(join("src", "state", "atoms"));
  let changed = 0;
  for (const path of collectPaths(paths)) {
    const source = readFileSync(path, "utf8");
    const next = rewriteSource(source, exportMap, { only });
    if (next === source) continue;
    changed += 1;
    console.log(path);
    if (!dryRun) writeFileSync(path, next);
  }
  console.log(`${changed} files changed`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  run(process.argv.slice(2));
}

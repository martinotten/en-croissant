import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { after, before, describe, test } from "node:test";

const repoRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const fixtureRoot = join(repoRoot, "scripts/fixtures/dependency-gate");

describe("dependency rules", () => {
  let root;
  let violations = [];

  const has = (rule, from, to) =>
    violations.some((entry) => entry.rule.name === rule && entry.from === from && entry.to === to);

  before(async () => {
    root = await mkdtemp(join(tmpdir(), "dependency-gate-"));
    const fixtureFiles = await allFiles(fixtureRoot);
    await Promise.all(fixtureFiles.map((file) => copyFixture(root, file)));
    await writeFile(
      join(root, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: { baseUrl: ".", paths: { "@/*": ["src/*"] } },
      }),
    );
    await writeFixture(
      root,
      "node_modules/react/index.d.ts",
      "export function useState(): unknown;",
    );
    await writeFixture(root, "node_modules/chessops/index.d.ts", "export type Square = string;");
    await writeFixture(
      root,
      "node_modules/@lichess-org/chessground/index.d.ts",
      "export type DrawShape = unknown;",
    );

    const report = JSON.parse(
      execFileSync(
        join(repoRoot, "node_modules/.bin/depcruise"),
        ["--config", join(repoRoot, ".dependency-cruiser.cjs"), "--output-type", "json", "src"],
        { cwd: root, encoding: "utf8" },
      ),
    );
    violations = report.summary.violations;
  });

  after(async () => {
    await rm(root, { recursive: true, force: true });
  });

  test("domain code may import chessops but not framework packages", () => {
    assert.ok(
      has("domain-chessops-only-external", "src/domain/direct.ts", "node_modules/react/index.d.ts"),
      "direct framework import",
    );
    assert.ok(
      !has(
        "domain-chessops-only-external",
        "src/domain/chessops.ts",
        "node_modules/chessops/index.d.ts",
      ),
      "chessops is allowed in domain",
    );
  });

  test("type-only and re-export edges into legacy code are flagged", () => {
    assert.ok(
      has("legacy-src-bindings", "src/domain/type-only.ts", "src/bindings/types.ts"),
      "type-only aliased import",
    );
    assert.ok(
      has("legacy-core-utils", "src/domain/reexport.ts", "src/utils/unwrap.tsx"),
      "re-export to legacy utility",
    );
  });

  test("transitive paths through legacy utilities and the Chessground adapter are flagged", () => {
    assert.ok(
      has(
        "domain-chessops-only-external",
        "src/domain/through-unwrap.ts",
        "node_modules/react/index.d.ts",
      ),
      "transitive path through utils/unwrap.tsx",
    );
    assert.ok(
      has(
        "domain-no-presentation-or-platform",
        "src/domain/through-chessground.ts",
        "src/adapters/chessground/index.ts",
      ),
      "transitive path through Chessground adapter",
    );
    assert.ok(
      has(
        "infrastructure-adapters-no-ui-adapter-reachability",
        "src/adapters/infrastructure/through-chessground.ts",
        "src/adapters/chessground/index.ts",
      ),
      "infrastructure path through Chessground adapter",
    );
  });

  test("application code cannot reach adapters", () => {
    assert.ok(
      has(
        "application-no-adapters-or-presentation",
        "src/application/through-adapter.ts",
        "src/adapters/infrastructure/index.ts",
      ),
      "application cannot reach adapters",
    );
  });

  test("state atoms avoid the barrel and imports across feature modules", () => {
    assert.ok(
      has("no-state-atoms-barrel", "src/state/barrel-user.ts", "src/state/atoms/index.ts"),
      "import through the atoms barrel",
    );
    assert.ok(
      has(
        "state-atoms-shared-siblings-only",
        "src/state/atoms/game.ts",
        "src/state/atoms/practice.ts",
      ),
      "feature atom module imports another feature module",
    );
    assert.ok(
      !violations.some(
        (entry) =>
          entry.rule.name === "state-atoms-shared-siblings-only" &&
          entry.to === "src/state/atoms/tabs.ts",
      ),
      "shared tabs module is allowed",
    );
  });

  test("unresolved imports are reported for aliased and relative specifiers", () => {
    assert.ok(
      has("unresolved-source-import", "src/domain/unresolved.ts", "@missing/not-found"),
      "unresolved alias",
    );
    assert.ok(
      violations.some(
        (entry) =>
          entry.rule.name === "unresolved-source-import" &&
          entry.from === "src/domain/unresolved-relative.ts",
      ),
      JSON.stringify(
        violations.filter((entry) => entry.from === "src/domain/unresolved-relative.ts"),
      ),
    );
  });
});

async function allFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  return (
    await Promise.all(
      entries.map((entry) => {
        const path = join(directory, entry.name);
        return entry.isDirectory() ? allFiles(path) : [path];
      }),
    )
  ).flat();
}

async function copyFixture(root, file) {
  const target = join(root, relative(fixtureRoot, file));
  await mkdir(dirname(target), { recursive: true });
  await writeFile(target, await readFile(file));
}

async function writeFixture(root, path, contents) {
  const target = join(root, path);
  await mkdir(dirname(target), { recursive: true });
  await writeFile(target, contents);
}

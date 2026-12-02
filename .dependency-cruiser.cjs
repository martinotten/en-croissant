/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: "no-state-atoms-barrel",
      comment:
        "Import atoms from their feature module (src/state/atoms/<feature>.ts), not from a barrel; see .agent/plans/split-atoms.md.",
      severity: "error",
      from: { path: "^src/" },
      to: { path: "^src/state/(atoms\\.tsx?|atoms/index\\.tsx?)$" },
    },
    {
      name: "state-atoms-shared-siblings-only",
      comment:
        "Feature atom modules may only import the shared modules tabs, tabScoped, engines and preferences/* from src/state/atoms.",
      severity: "error",
      from: { path: "^src/state/atoms/" },
      to: { path: "^src/state/atoms/(?!(tabs|tabScoped|engines)\\.ts$|preferences/)" },
    },
    {
      name: "legacy-core-utils",
      severity: "error",
      from: { path: "^src/(domain|application)/" },
      to: { path: "^src/utils/" },
    },
    {
      name: "legacy-src-bindings",
      severity: "error",
      from: { path: "^src/(?!adapters/|bindings/)" },
      to: { path: "^src/bindings/" },
    },
    {
      name: "domain-no-presentation-or-platform",
      severity: "error",
      from: { path: "^src/domain/" },
      to: { path: "^src/(?!domain/|utils/)", reachable: true },
    },
    {
      name: "application-no-adapters-or-presentation",
      severity: "error",
      from: { path: "^src/application/" },
      to: {
        path: "^(src/(?!application/|domain/|utils/)|node_modules/(?!\\.pnpm/chessops@[^/]+/node_modules/chessops(?:/|$)))",
        reachable: true,
      },
    },
    {
      name: "domain-chessops-only-external",
      severity: "error",
      from: { path: "^src/domain/" },
      to: {
        path: "^node_modules/(?!\\.pnpm/chessops@[^/]+/node_modules/chessops(?:/|$)|chessops(?:/|$))",
        reachable: true,
      },
    },
    {
      name: "infrastructure-adapters-no-ui-or-chessground",
      severity: "error",
      from: { path: "^src/adapters/(?!feedback/|chessground/)" },
      to: {
        path: "^(src/(components|routes|state|hooks|chessground|utils/unwrap\\.tsx)|node_modules/(react/|react-dom/|@mantine/|@tabler/|@lichess-org/chessground/|\\.pnpm/(react@|react-dom@|@mantine\\+|@tabler\\+|@lichess-org\\+chessground@)))",
        reachable: true,
      },
    },
    {
      name: "infrastructure-adapters-no-ui-adapter-reachability",
      severity: "error",
      from: { path: "^src/adapters/(?!feedback/|chessground/)" },
      to: { path: "^src/adapters/(feedback|chessground)/", reachable: true },
    },
    {
      name: "unresolved-source-import",
      severity: "error",
      from: { path: "^src/" },
      to: { couldNotResolve: true },
    },
  ],
  options: {
    doNotFollow: { path: "node_modules" },
    exclude: { path: "(^|/)__tests__(/|$)|(^|/)tests(/|$)|\\.test\\.[jt]sx?$" },
    tsConfig: { fileName: "tsconfig.json" },
    tsPreCompilationDeps: true,
    enhancedResolveOptions: {
      exportsFields: ["exports"],
      conditionNames: ["types", "import", "require", "default"],
    },
    reporterOptions: { dot: { theme: { graph: { splines: "ortho" } } } },
  },
};

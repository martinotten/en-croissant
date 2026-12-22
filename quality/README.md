# Quality gates

Every change passes automated gates in CI before anyone reviews it. They follow two rules:

1. **New code is held to strict limits.** Existing code is measured against a committed baseline
   instead, so the gates could be switched on without a big clean-up.
2. **Gates only get stricter.** A count of violations may only go down, a coverage percentage
   may only go up, and the gate configuration may not be relaxed. Nothing in the tooling allows
   an exception; loosening a gate means changing this tooling in a reviewed PR.

## What runs where

| Gate           | What it checks                                                                                                                                             | CI job                               | Locally                                                                                               |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ | ----------------------------------------------------------------------------------------------------- |
| Ratchet (TS)   | per file and rule: strict oxlint (`quality/oxlintrc.json`), strict `tsc` flags, unjustified suppressions, duplicated code; total unit coverage             | `test`                               | `pnpm test:coverage && pnpm quality:check:ts`                                                         |
| Ratchet (Rust) | per file and lint: clippy with the extra lints in `quality/config.json` and limits in `src-tauri/clippy.toml`, unjustified `#[allow]`; total Rust coverage | `rust`                               | `node scripts/coverage.mjs --rust && pnpm quality:check:rust`                                         |
| Guard          | baselines, `quality/config.json`, `quality/oxlintrc.json` and `src-tauri/clippy.toml` are not looser than on the base commit                               | `test`                               | `pnpm quality:guard <base-sha>`                                                                       |
| Diff coverage  | changed executable lines and branches covered by unit, E2E (Chromium) or Rust tests: ≥ `thresholds.diffCoverage`                                           | `diff-coverage` (PRs)                | `pnpm quality:diff-coverage master coverage/lcov.info coverage/e2e-lcov.info coverage/rust/lcov.info` |
| Mutation       | Stryker on the changed TS lines, cargo-mutants on the changed Rust functions: score ≥ `thresholds.mutation`                                                | `mutation-ts`, `mutation-rust` (PRs) | `pnpm quality:mutation ts master` / `rust master`                                                     |
| Rust basics    | `cargo fmt --check`, clippy builds, tests pass                                                                                                             | `rust`                               | `cd src-tauri && cargo fmt --check && cargo test`                                                     |
| Existing       | `tsc`, oxlint, oxfmt, dependency-cruiser ratchet, i18n, unit and E2E tests                                                                                 | `test`, `e2e`                        | `pnpm lint:ci`, `pnpm test`, `pnpm test:e2e`                                                          |

Collect E2E coverage with `pnpm test:e2e:coverage`. Rust coverage needs `cargo-llvm-cov` and the
`llvm-tools-preview` component (or `LLVM_COV`/`LLVM_PROFDATA` pointing at an LLVM install).

## Native app and shared crates

`apps/ec-gpui` and `crates/*` have the same gates in an area of their own, `gpui`, run by
`.github/workflows/gpui-quality.yml`. It does not depend on the React and Tauri jobs, which go away
with that app.

| Gate          | CI job          | Locally                                                                        |
| ------------- | --------------- | ------------------------------------------------------------------------------ |
| Ratchet       | `gpui-quality`  | `pnpm quality:coverage:gpui && pnpm quality:check:gpui`                        |
| Diff coverage | `gpui-quality`  | `node scripts/quality/diff-coverage.mjs --gpui mo/master coverage/gpui/*.lcov` |
| Mutation      | `gpui-mutation` | `pnpm quality:mutation gpui mo/master` (add crate folders to test only those)  |

- Coverage is kept per crate, so a well-tested crate can't hide a loss in another.
- The limits are in `quality/clippy.toml`. Plain `cargo clippy` doesn't read it.
- Mutation testing runs on a temporary copy of the repository, because the crates use files outside
  their own folder.

## Limits for new code

New files start at zero, so they must meet every rule. A change to an existing file may not add
a violation to that file.

- Functions: complexity ≤ 10, nesting ≤ 3, ≤ 50 lines, ≤ 3 parameters; files ≤ 400 lines;
  ≤ 10 imports per module (tests are exempt from the length and import limits).
- TypeScript: `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `noImplicitReturns`,
  `noUnusedLocals`/`Parameters`, `noImplicitOverride`, `noFallthroughCasesInSwitch` on top of `strict`;
  no `any`, no non-null assertions, no floating or misused promises.
- Rust: no `unwrap`/`expect`/`panic!`/indexing outside tests, cognitive complexity ≤ 10,
  ≤ 50 lines and ≤ 4 arguments per function, nesting ≤ 4.
- No duplicated blocks of 10 or more lines.
- Changed lines ≥ 90 % covered (lines and branches), mutation score on changed code ≥ 95 %.

## Suppressions

A suppression needs a reason, otherwise it counts as a violation:

```ts
// oxlint-disable-next-line no-console -- startup banner is part of the CLI contract
// @ts-expect-error the generated binding lacks the optional field
// Stryker disable next-line StringLiteral: log text, not behaviour
```

```rust
#[allow(clippy::too_many_arguments, reason = "mirrors the UCI go command")]
```

Suppressions with a reason are listed in the CI summary for the reviewer.

## When a check fails

- **Regression:** a file has more violations than its baseline, or coverage dropped. Fix the
  code; the baseline will not accept more.
- **Improvement not locked in:** the code got better than the baseline. Run
  `pnpm quality:update:ts` (or `:rust`) and commit `quality/baseline/`. This keeps the gained
  ground: the baseline never keeps slack that a later change could use up.
- **Guard:** a baseline value, threshold or rule was loosened. Revert it. A moved file keeps its
  allowance when git detects the rename.
- **Diff coverage / mutation:** add or sharpen tests for the listed lines and surviving mutants.

`update` refuses to write a baseline while there is any regression, so it can't be used to
accept worse code.

## Rust baselines per platform

Rust compiles OS-specific code (`#[cfg(target_os = ...)]`) and coverage differs by OS, so the Rust
baseline is kept per platform: `quality/baseline/rust.linux.json` and `gpui.linux.json` are the ones
CI checks; a `*.darwin.json` serves local runs on macOS. To tighten the linux baseline from a Mac, download
the `quality-measured-rust` artifact of the CI run and run
`node scripts/quality/quality.mjs update rust --from rust.linux.json` on Linux, or copy the file
over `quality/baseline/rust.linux.json` when it is only lower (the guard rejects anything looser).

## Review

The gates run first; a review starts on green. An agent review (for example `/code-review` in
Claude Code, or the Copilot review on the PR) recommends, a human approves and merges. Agents
never approve or merge.

Background: `.agent/plans/quality-gates.md`.

# Quality gates

Every change to the native app (`apps/ec-gpui`) and the shared crates (`crates/*`) passes automated
gates in CI before anyone reviews it. They follow two rules:

1. **New code is held to strict limits.** Existing code is measured against a committed baseline
   instead, so the gates could be switched on without a big clean-up.
2. **Gates only get stricter.** A count of violations may only go down, a coverage percentage may only
   go up, and the gate configuration may not be relaxed. Nothing in the tooling allows an exception;
   loosening a gate means changing this tooling in a reviewed PR.

## What runs where

| Gate          | What it checks                                                                                                                       | CI job          | Locally                                                                          |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------ | --------------- | -------------------------------------------------------------------------------- |
| Ratchet       | per file and lint: clippy with the extra lints in `config.json` and limits in `clippy.toml`, unjustified `#[allow]`; coverage per crate | `gpui-quality`  | `node scripts/quality/coverage.mjs && node scripts/quality/quality.mjs check`    |
| Guard         | baselines, `config.json` and `clippy.toml` are not looser than on the base commit                                                    | `gpui-quality`  | `node scripts/quality/quality.mjs guard <base-sha>`                              |
| Diff coverage | changed executable lines covered by tests: ≥ `thresholds.diffCoverage`                                                               | `gpui-quality`  | `node scripts/quality/diff-coverage.mjs <base-sha> coverage/rust/*.lcov`         |
| Mutation      | cargo-mutants on the changed functions: score ≥ `thresholds.mutation.rust`                                                           | `gpui-mutation` | `node scripts/quality/mutation.mjs changed <base-sha> [<crate-dir>...]`          |
| Rust basics   | `cargo fmt --check`, clippy without warnings, tests on Linux, Windows and macOS                                                      | `preview`       | see [CONTRIBUTING.md](../CONTRIBUTING.md)                                        |

- Coverage needs `cargo-llvm-cov` and the `llvm-tools-preview` component (or `LLVM_COV`/`LLVM_PROFDATA`
  pointing at an LLVM install). It is kept per crate, so a well-tested crate can't hide a loss in
  another.
- Mutation testing needs `cargo-mutants`. It runs on a temporary copy of the committed files, because
  the crates use files outside their own folder.
- Diff coverage skips a changed file that no coverage report lists only if it has no functions and no
  macro calls, for example a file with constants.
- Plain `cargo clippy` doesn't read `quality/clippy.toml`.

## Limits for new code

New files start at zero, so they must meet every rule. A change to an existing file may not add a
violation to that file.

- No `unwrap`/`expect`/`panic!`/indexing outside tests, cognitive complexity ≤ 10, ≤ 50 lines and
  ≤ 4 arguments per function, nesting ≤ 4.
- Changed lines ≥ 90 % covered, mutation score on changed code ≥ 95 %.

## Suppressions

A suppression needs a reason, otherwise it counts as a violation:

```rust
#[allow(clippy::too_many_arguments, reason = "mirrors the UCI go command")]
```

Suppressions with a reason are listed in the CI summary for the reviewer.

## When a check fails

- **Regression:** a file has more violations than its baseline, or coverage dropped. Fix the code; the
  baseline will not accept more.
- **Improvement not locked in:** the code got better than the baseline. Download the
  `quality-measured-gpui` artifact of the CI run, run
  `node scripts/quality/quality.mjs update <gpui.linux.json>` and commit `quality/baseline/`. This keeps
  the gained ground: the baseline never keeps slack that a later change could use up.
- **Guard:** a baseline value, threshold or rule was loosened. Revert it. A moved file keeps its
  allowance when git detects the rename.
- **Diff coverage / mutation:** add or sharpen tests for the listed lines and surviving mutants.

`update` refuses to write a baseline while there is any regression, so it can't be used to accept worse
code. The baseline is kept per platform, because Rust compiles OS-specific code. CI checks
`quality/baseline/gpui.linux.json`.

## Review

The gates run first; a review starts on green. An agent review recommends, a human approves and merges.
Agents never approve or merge.

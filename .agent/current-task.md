# Current task

## Goal

PR #8 (martinotten/en-croissant, branch `fix/pgn-and-session-data-loss`): finish the PGN/session fixes
and put the native app and shared crates under the quality gates. The user wants to remove the
React/Tauri app soon; gates for the new code matter more than its remaining failures.

## Current state

- Pushed to `mo`: `master` (c7aa06d6) and the branch up to 6cf8550e. In CI, `rust`, `mutation-rust` and
  `mutation-ts` pass.
- Local, not pushed: tests for surviving mutants, and the `gpui` quality area
  (`.github/workflows/gpui-quality.yml`, `scripts/quality/`, `quality/clippy.toml`).
- Mutation score of the PR's new code: 97.9 % (gate 95).
- Apple Silicon: app and shared-crate tests pass locally; CI still gets no arm64 runner.

## Next steps

1. Push to `mo` after asking (never `origin`, which is upstream).
2. `gpui-quality` fails until `quality/baseline/gpui.linux.json` exists: download
   `quality-measured-gpui` from that run, then
   `node scripts/quality/quality.mjs update gpui --from <file>` and commit.
3. The `test` job still fails on the 76 TypeScript regressions (leave alone) and on
   `i18next-cli extract --ci`. Do not commit what that command writes: it adds empty translations that
   break the `ec-i18n` tests.

## Relevant files

- `quality/README.md`, `scripts/quality/`, `.github/workflows/gpui-quality.yml`

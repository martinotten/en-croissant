# Plan: tidy the code shape from the last 3 commits

Worktree: `.worktrees/code-shape` (branch `chore/code-shape`, from `a0c6de0f`).
Repowise action `en-croissant`, 3 findings in 3 files.

## Verification (live, `repowise health --file`, recomputed)

Facts hold; the stored analysis matches the working tree at `a0c6de0f`.

| Item | Live finding | Confirm |
| --- | --- | --- |
| `scripts/lint-deps-fixtures.mjs:12` test callback | `large_method` high, 122 NLOC body, −1.28; plus 2 × `io_in_loop` medium (−0.00) | holds |
| `src/application/files/saveFile.ts:58` saveFile | `complex_method` high, CCN 18, −1.15 | holds |
| `src/application/game/startGame.ts:140` startGame | `complex_method` high, CCN 15, −1.25 | holds |

Out of scope but noted: `getDefaultGameFilename` (`saveFile.ts`, `complex_method` medium, −0.67)
also open — the action names `saveFile` only, so it stays unless asked.

## Baseline (before)

- `node --test scripts/lint-deps-fixtures.mjs` → 1 pass
- `vitest run` on `src/application/{files,game}/tests/{saveFile,startGame}.test.ts`
  + `src/adapters/tauri/{saveFile,startGame}.test.ts` → 17 pass

## Changes

1. `scripts/lint-deps-fixtures.mjs` — keep one `depcruise` run, move fixture copy + run into
   `before`/`after` hooks inside a `describe`, split the 13 assertions into 6 named `test()`s
   (domain externals, legacy/re-export, transitive, infrastructure, state atoms, unresolved).
   Same fixture, same assertions; per-test callback drops from 122 lines to <30.
2. `src/application/files/saveFile.ts` — extract `saveToDatabase` (own error handling),
   `chooseFileTarget` (dialog/copy/metadata), `resolveFileTarget` and `fileMetadata`; `saveFile` becomes the
   write + state step. Behaviour and call order unchanged (covered by `saveFile.test.ts`,
   including the copy-before-write order assertion).
3. `src/application/game/startGame.ts` — extract `eventName`, `engineEloFields`,
   `timeControlFields`, `buildHeaders`; `startGame` keeps players → config → port → headers.
   Header assembly is pure, so `startGame.test.ts` covers it byte-for-byte.

## Gates

After each file: `repowise health --recompute --file <file>` (findings must close, no new ones),
then `node --test scripts/lint-deps-fixtures.mjs`, the two vitest suites, `tsc --noEmit`,
`oxfmt --check`, `oxlint` (for `src/`), and the dependency gate at the end. Note: `pnpm lint:deps`
fails in a worktree with pnpm 12 (`ERR_PNPM_PRIVATE_INSTALL_CREATE` on the private store dir), so
run its two commands directly: `node_modules/.bin/oxlint` and `node scripts/lint-deps.mjs`.

Restore `.repowise/` cache writes from `--recompute` before committing; never commit them.

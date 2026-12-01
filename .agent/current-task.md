# Current task

## Goal

Repowise action: "Break up Page" in `src/components/settings/SettingsPage.tsx` (CCN 31, large_method). Done when it leaves Fix first on the next update.

## Current state

Done (commit `086e9893`). `Page` went from ~885 lines to ~30; file CCN 31 → 7. Verified after commit + repowise update: Page no longer appears in Fix first (top 3 now: Board, BoardGame, Puzzles).

Structure after refactor (same file):
- `useSettings()` — owns the settings array (incl. `getTitleBarSetting` helper for the platform-conditional entry, `selectSetting`/`directorySetting` factories) + `useLoaderData` for `version`.
- `useCategoryInfo()` — category title/desc/icon map (icons are a module-level `CATEGORY_ICONS` record; `CATEGORY_LABELS`/`CATEGORY_IDS` explicit).
- `filterSettings()` — pure search filter.
- `SearchBox`, `SearchResults`, `CategoryPanel`, `KeybindsPanel` (owns `keyMapAtom`), `SettingsTabs` (owns the Tabs list + panels, keybinds panel in its original position), all module-level.
- `Page` composes the above; no `useTranslation` left in it.

Verification (before and after): `vitest run` 141 passed / 2 expected fail (unchanged); `tsc --noEmit` clean; `oxlint` clean on the file; `oxfmt --check` clean; `vite build` OK. A throwaway render smoke test (SSR + DOM search interaction) passed and was deleted — no test file added to the repo.

Note: pre-existing uncommitted changes (package.json, pnpm-lock.yaml, .vscode/extensions.json) are not part of the commit.

## Next steps

1. None required. Note the file now flags `large_method` on `useSettings` (-3.20) instead of Page — a separate finding; splitting the settings array into its own module (e.g. `settings.ts`) is the natural next step if wanted.
2. Untested file remains untested (no test renders SettingsPage).

## Relevant files

- `src/components/settings/SettingsPage.tsx`

## Environment constraint (important)

The agent shell sandbox denies writes outside the repo and `/tmp`, so pnpm fails with `ERR_PNPM_ENGINE_IDENTITY_UNVERIFIABLE`. Prefix pnpm commands with:

```sh
PNPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS=false \
PNPM_CONFIG_CACHE_DIR=/tmp/pnpm-cache \
PNPM_CONFIG_STATE_DIR=/tmp/pnpm-state pnpm ...
```

Bins in `node_modules/.bin` (vitest, tsc, oxlint, oxfmt, vite) run directly without pnpm. `repowise` commands are unaffected.

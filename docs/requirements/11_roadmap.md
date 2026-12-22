# Roadmap

The roadmap is **milestone- and gate-based**; there are no fixed calendar
dates for future work. Completed phases landed on 2026-12-19 to 2026-12-21
(dates from `git log`). Phase definitions and gates come from
[`GPUI-MIGRATION.md`](../../GPUI-MIGRATION.md) and the
[parity checklist](../gpui/parity-checklist.md); the release and default-switch
runbook is in [packaging](../gpui/packaging.md#default-switch).

```mermaid
timeline
    title En Croissant to Kingfisher roadmap
    section Completed
        2026-12-19 : Ratcheting quality gates
        2026-12-20 : Phase 0 baseline
        2026-12-20 : Phase 1 board and service boundary
        2026-12-20 : Phase 2 analysis end to end
        2026-12-20 : Phase 3 remaining workflows
        2026-12-20 : Parity rounds 7 to 11 and separate stable identity
        2026-12-21 : Signing and 60 Hz pacing deferred
        2026-12-21 : Tauri import removed (ADR-014)
    section Current
        Release readiness : Performance suite x10 on fixed Mac hardware
        Release readiness : Installed-build and preview-profile copy gates
        Release readiness : Maintainer actions for OAuth check and repository rename
    section Next
        First Kingfisher stable release : Manual workflow_dispatch channel stable
        First Kingfisher stable release : Ad-hoc signed or unsigned installers
        Default switch : As soon as parity is reached and gates are green
        Remove React and Tauri : Together with the default switch, no fallback window
    section Later
        In-app updater : Download install and rollback
        Signing and notarisation : Apple and Windows certificates
        60 Hz frame pacing : Judge or fix GPUI 0.3 pacing
        Keychain rename : Migrate org.encroissant.accounts
```

## Completed phases

| Phase                                    | Scope                                                                                                                                                                          | Status (2026-12-21)                                                                                                                                                                                                                                                                                                                                   |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Phase 0 — baseline**                   | Parity checklist, deterministic PGN fixtures exported from TypeScript, fixed-hardware measurement protocol                                                                     | Artifacts in [`docs/gpui`](../gpui/README.md): [parity checklist](../gpui/parity-checklist.md), [PGN fixtures](../gpui/pgn-fixtures.md), [measurement protocol](../gpui/measurement-protocol.md), exporter `scripts/gpui/export-pgn-fixtures.ts`; committed 2026-12-20 (`fa8d0cad`). Tauri baseline measurements remain part of the performance gate. |
| **Phase 1 — board and service boundary** | `apps/ec-gpui` with pinned GPUI 0.3.0, shared crates extracted, fixture-backed PGN/navigation, UCI analysis, preview packaging                                                 | Implemented (`83a7cbfa`, `a3421af7`, `3ed34b1a`); preview is packaged by `gpui-release.yml`. Installed-build matrix gate still open.                                                                                                                                                                                                                  |
| **Phase 2 — analysis end to end**        | Tabs, split layouts, editing, rich comments, reports, safe saving and auto-save, settings, i18n, accessibility roles, image import/export, welcome                             | All phase 2 features implemented; the phase 2 gate is **not passed**: installed-build checks, real IME, screen-reader checks (VoiceOver, Narrator, Orca) and keyboard-only play on installed builds are still open (see [`docs/gpui/README.md`](../gpui/README.md)).                                                                                  |
| **Phase 3 — remaining workflows**        | Databases, Play, puzzles and practice, accounts and imports, with GPUI acceptance scenarios                                                                                    | Implemented with unit tests and acceptance scenarios (`dd7c3548`, `acceptance::*`); installed-platform verification remains open per workflow.                                                                                                                                                                                                        |
| **Parity rounds 7–11**                   | In-place Edit Position, cloud engines/ChessDB, report WDL, Mosaic layouts, restorable Play snapshots, rich comments, keyboard focus/focus rings, parity checklist refresh      | Closed or documented in the [parity checklist](../gpui/parity-checklist.md#a-remaining-functional-gaps-ranked-by-user-impact); remaining gaps are listed there (for example spell-check, PGN token lexer, live Play restore).                                                                                                                         |
| **Identity and licensing**               | Stable channel Kingfisher identity (`brand::stable_identity`, packaging guard), preview/stable switch, 3D board mode removed from both apps                                    | Decided 2026-12-20 (`04a4659a`, `302ff486`), renamed to Kingfisher on 2026-12-22 (ADR-017); switch-over checklist open items are the maintainer actions below.                                                                                                                                                                                        |
| **Gate decisions**                       | Signing/notarisation and the 60 Hz frame-pacing criterion deferred to a later version                                                                                          | Decided 2026-12-21 (`09216c11`, ADR-010, ADR-009); first stable versions ship ad-hoc/unsigned and say so in the release notes.                                                                                                                                                                                                                        |
| **Tauri import removed**                 | En Croissant (Tauri) import wizard/export/GUI, welcome detection, `ec-migration` removed; preview→stable profile copy kept; Databases help note lists old Tauri app-data paths | Decided 2026-12-21 (ADR-014); users add databases manually, and practice deck progress/open tabs of exporter users are not carried over.                                                                                                                                                                                                              |

## Current: release-readiness gates

Open before Kingfisher becomes the default (details in
[default-switch readiness](../gpui/parity-checklist.md#default-switch-readiness)
and [packaging](../gpui/packaging.md#default-switch)):

- **Performance:** complete the fixed-hardware protocol with the Tauri
  baseline and ×10 runs at display scales 1.0 and 2.0; the 60 Hz frame-pacing
  criterion is recorded but waived for the first stable versions.
- **React checks after 3D removal:** run `pnpm tsc && pnpm test` on the React
  side.
- **Installed-build checks** on macOS arm64/x64, Windows x64 and Linux x64
  (X11, Wayland, AppImage): coexistence with Tauri and preview,
  upgrade/rollback, `.pgn` association, deep links, single-instance
  forwarding, IME, screen readers, keyboard-only play and orphan-engine cleanup
  on Windows; verify the first unsigned/ad-hoc installers.
- **Preview-profile migration:** verify the automatic preview→stable profile
  copy, marker and rollback runbook on installed builds. The real
  Tauri-profile import rehearsal gate was removed with the Tauri import
  (decision 2026-12-21, ADR-014); Tauri users add databases manually.
- **Quality baseline:** add the missing `quality/baseline/rust.linux.json`.
- **Maintainer actions:** check the Lichess sign-in with client id
  `io.github.martinotten.kingfisher-chess` and rename the GitHub repository to `martinotten/kingfisher-chess`.
- **Known functional gaps** listed in the parity checklist must be closed or
  explicitly waived (for example spell-check has no GPUI 0.3 API, restored Play
  tabs are reviewable snapshots only, no PGN token-lexer parity).

## Next: first stable release, default switch and React/Tauri removal

1. **First Kingfisher stable release:** run `.github/workflows/gpui-release.yml`
   manually with `channel: stable` and create a `kingfisher-chess-v*` tag (for example
   `kingfisher-chess-v0.1.0`). The artifacts are ad-hoc signed (macOS, not notarised)
   and unsigned (Windows, Linux); the release notes state this. Check for
   updates opens the release page only. Publishing drafts is manual.
2. **Default switch:** after the gates and maintainer actions are green, flip
   the default release path in `gpui-release.yml` to stable (`kingfisher-chess-v*`),
   while preview stays buildable from the same commit for rollback and
   `EC_GPUI_CHANNEL` still defaults to `preview` locally until then.
3. **No Tauri fallback window (decided 2026-12-21):** there is no planned
   return to Tauri. Rollback after the switch means going back to an earlier
   Kingfisher or preview build; Kingfisher still never touches Tauri's profile,
   URL scheme or updater feed/keys
   ([packaging](../gpui/packaging.md#default-switch)).
4. **Remove React/Tauri together with the default switch**, after a final
   audit of asset preparation, translation tooling and test coverage
   ([`GPUI-MIGRATION.md`](../../GPUI-MIGRATION.md), release gate).

## Later

- In-app updater with download, install and rollback (never reusing Tauri's
  updater keys or feed).
- Code signing and notarisation for macOS and Windows.
- 60 Hz frame-pacing judgement or fix (for example baseline-relative
  allowance, GPUI pacing patch or native 60 Hz monitor).
- Keychain service rename from `org.encroissant.accounts` with a one-time
  credential migration.
- Extend quality, coverage and mutation ratchets to `apps/ec-gpui` and the
  shared crates; close remaining parity gaps that were waived.

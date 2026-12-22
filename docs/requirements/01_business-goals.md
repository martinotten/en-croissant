# Business Goals

This repository is a fork of [En Croissant](https://github.com/franciscoBSalgueiro/en-croissant)
by Francisco Salgueiro (GPL-3.0). It is replacing the shipping React/Tauri
web-view desktop app with a native Rust desktop app built with GPUI
([`apps/ec-gpui/`](../../apps/ec-gpui/)) and UI-framework-free shared crates
([`crates/`](../../crates/)). The native app is developed as a preview channel
first and becomes the stable channel **Kingfisher**. The migration plan and
gates are in [`GPUI-MIGRATION.md`](../../GPUI-MIGRATION.md) and
[`docs/gpui/packaging.md`](../gpui/packaging.md).

## Vision

A fast, native, offline-first desktop chess toolkit that keeps every workflow
of En Croissant, never endangers the user's games, files or privacy, and can be
installed next to the existing Tauri app under its own stable identity
**Kingfisher**.

## Business Goals

Goals use the PAM form (Purpose, Advantage, Metric). The product backlog in
[`04_product-backlog.md`](04_product-backlog.md) implements these goals, and
the quality requirements in
[`06_quality-requirements.md`](06_quality-requirements.md) make their success
measurable.

### BG-1: Native desktop replacement without workflow loss

| PAM           | Description                                                                                                                                                                                                                                                                                                                                                        |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Purpose**   | Replace the React/Tauri web-view application with a native Rust/GPUI application on the existing desktop platforms (macOS arm64/x64, Windows x64, Linux x64 X11/Wayland).                                                                                                                                                                                          |
| **Advantage** | Native rendering stays responsive while engines analyse, startup and memory use improve, and one Rust core serves both shells during the transition. Measured on an M4 Max at display scale 2.0: warm launch **222 ms vs 618 ms** and RSS **153 MB vs 321 MB** (GPUI vs Tauri).                                                                                    |
| **Metric**    | All workflow rows in the [parity checklist](../gpui/parity-checklist.md#routes-and-user-workflows) are implemented with automated evidence or have an explicitly approved exception; the [default-switch gates](../gpui/packaging.md#default-switch) are green; the performance gate in QR-4 and launch/memory comparison in QR-5 pass against the Tauri baseline. |

Links: Epics [1](04_product-backlog.md#epic-1-analyse-and-annotate-games)–[10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation),
[ADR-001](../architecture/09_architecture_decisions.md) (native executable next
to Tauri, React removed once gates pass).

### BG-2: Protect user data

| PAM           | Description                                                                                                                                                                                                                                                                                                                                                                                                       |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Purpose**   | Guarantee that user games, PGN files, DuckDB databases and application profiles are never lost, silently overwritten or corrupted.                                                                                                                                                                                                                                                                                |
| **Advantage** | Users can edit and auto-save confidently across tabs and sessions; existing En Croissant (Tauri) data stays untouched (the Tauri profile is never read or written) and remains available if the user opens it manually.                                                                                                                                                                                           |
| **Metric**    | Only Ctrl/Cmd+S and auto-save overwrite the opened file, and only atomically with round-trip verification; Save As never overwrites; auto-save pauses on external change, read-only files or unrepresentable encoding; a corrupt `tabs.json` is quarantined, never deleted; the Tauri profile is never read or modified; databases outside the native profile's `databases/` folder are read-only (QR-13, QR-15). |

Links: Epics [3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving),
[4](04_product-backlog.md#epic-4-game-databases),
[9](04_product-backlog.md#epic-9-migration-from-en-croissant-tauri);
[ADR-005](../architecture/09_architecture_decisions.md),
[ADR-006](../architecture/09_architecture_decisions.md),
[ADR-014](../architecture/09_architecture_decisions.md#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant).

### BG-3: Offline-first, privacy-respecting chess toolkit

| PAM           | Description                                                                                                                                                                                                                                                                                                                                                |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Purpose**   | Keep all core study, analysis, database, play and training workflows usable without a network connection, and respect user privacy and autonomy while online.                                                                                                                                                                                              |
| **Advantage** | Users can rely on the app offline; no hidden traffic, telemetry, engine execution or downloads happen behind their back.                                                                                                                                                                                                                                   |
| **Metric**    | Network access can be disabled in Settings and gates all external requests; no engine starts and no resource downloads without an explicit user action; no telemetry client exists in GPUI (the persisted toggle sends nothing); account tokens live only in the OS keychain with no plaintext fallback, and `accounts.json` is token-free (QR-17, QR-18). |

Links: Epics [2](04_product-backlog.md#epic-2-engine-analysis),
[7](04_product-backlog.md#epic-7-online-accounts-and-imports),
[8](04_product-backlog.md#epic-8-engine-and-resource-management);
[ADR-012](../architecture/09_architecture_decisions.md).

### BG-4: Independent stable identity — Kingfisher

| PAM           | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Purpose**   | Ship the stable channel as **Kingfisher** under its own identity so it can coexist with the Tauri app and the preview channel without collisions.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| **Advantage** | Users can install Kingfisher alongside En Croissant, keep their preview profile via a staged, verified copy, and fall back to preview or an earlier Kingfisher build at any time.                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| **Metric**    | Stable identity is `io.github.martinotten.kingfisher-chess`, `kingfisher-chess://`, profile `kingfisher-chess`, package `kingfisher-chess`, releases repo `martinotten/kingfisher-chess` and tag prefix `kingfisher-chess-v*`, all distinct from Tauri (`org.encroissant.app`, `encroissant://`) and preview; first stable launch copies the preview profile with staging, verification and `profile_migration.json`; the Tauri profile is never read or written and there is no Tauri import (users add databases manually via the Databases help note/Open database); coexistence/upgrade/rollback checks pass on installed builds (QR-8). |

Links: Epics [9](04_product-backlog.md#epic-9-migration-from-en-croissant-tauri),
[10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation);
[ADR-006](../architecture/09_architecture_decisions.md),
[ADR-008](../architecture/09_architecture_decisions.md),
[ADR-010](../architecture/09_architecture_decisions.md),
[ADR-014](../architecture/09_architecture_decisions.md#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant).

### BG-5: Maintainable, separable core

| PAM           | Description                                                                                                                                                                                                                                                                                                                                   |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Purpose**   | Keep chess, database, engine, account, puzzle, practice, i18n and sound logic independent of any UI framework in shared crates.                                                                                                                                                                                                               |
| **Advantage** | The UI can change (or the Tauri shell can be removed) without touching domain logic; behaviour is tested once in the core and reused by both shells.                                                                                                                                                                                          |
| **Metric**    | `crates/ec-domain`, `ec-services`, `ec-db`, `ec-game`, `ec-accounts`, `ec-puzzles`, `ec-practice`, `ec-i18n` and `ec-sound` stay free of `tauri`/`gpui` dependencies (checked in CI); GPUI unit/acceptance/fixture tests run in the `gpui-preview.yml` workflow; new code respects the documented quality limits and ratchets (QR-20, QR-21). |

Links: Epic [1](04_product-backlog.md#epic-1-analyse-and-annotate-games)–[10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation);
[ADR-002](../architecture/09_architecture_decisions.md),
[ADR-003](../architecture/09_architecture_decisions.md),
[ADR-004](../architecture/09_architecture_decisions.md).

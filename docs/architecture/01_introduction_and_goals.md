# Introduction and Goals

This repository contains a cross-platform desktop chess toolkit. It is a fork
of [En Croissant](https://github.com/franciscoBSalgueiro/en-croissant) by
Francisco Salgueiro (GPL-3.0) and is in the middle of a **migration from a
React/Tauri web-view application to a native Rust application built with
[GPUI](https://gpui.rs)**.

Two desktop clients currently live side by side:

| Client                   | Location                                              | Role today                                                                 | Identity                                                                                                  |
| ------------------------ | ----------------------------------------------------- | -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| **En Croissant (Tauri)** | `src/` (React + TypeScript), `src-tauri/` (Rust host) | Shipping release and behaviour reference                                   | `org.encroissant.app`, `encroissant://`                                                                   |
| **Native GPUI app**      | `apps/ec-gpui/` plus shared crates in `crates/`       | Preview channel now; stable channel **Kingfisher** will become the default | Preview `org.encroissant.preview`; stable `io.github.martinotten.kingfisher-chess`, `kingfisher-chess://` |

The React app will be removed once the native app reaches parity and passes the
release gates (see [Section 11](11_technical_risks.md) and
[`docs/gpui/packaging.md#default-switch`](../gpui/packaging.md#default-switch)).
This documentation describes the **target architecture (native GPUI app and
shared crates)** and covers the Tauri app only where it is still relevant
(behaviour reference and fallback until removal).

The requirements are documented in [`docs/requirements`](../requirements/)
(req42). This section only summarises them.

## Requirements Overview

The product lets chess players **study, analyse, store and train** chess
offline on their own computer, with optional online integrations.

| #   | Capability            | Summary                                                                                                                                                                       | Requirements                                                                                     |
| --- | --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| F1  | Analysis board        | Open PGN games, navigate and edit variation trees, annotate (NAGs, comments, arrows/shapes), set up positions, export images                                                  | [Epic 1](../requirements/04_product-backlog.md#epic-1-analyse-and-annotate-games)                |
| F2  | Engine analysis       | Run any UCI engine with multi-PV, evaluation bars/arrows, game reports, tablebase and opening-explorer lookups                                                                | [Epic 2](../requirements/04_product-backlog.md#epic-2-engine-analysis)                           |
| F3  | Files and saving      | Open/save PGN files safely (in-place save, no-clobber Save As, auto-save), recent files, session restore                                                                      | [Epic 3](../requirements/04_product-backlog.md#epic-3-files-sessions-and-safe-saving)            |
| F4  | Databases             | Import PGN into DuckDB databases, search positions/players/tournaments, edit and export games                                                                                 | [Epic 4](../requirements/04_product-backlog.md#epic-4-game-databases)                            |
| F5  | Play                  | Play against engines with clocks, premoves, takebacks, opening books                                                                                                          | [Epic 5](../requirements/04_product-backlog.md#epic-5-play-against-engines)                      |
| F6  | Training              | Puzzles with FSRS scheduling; repertoire practice with spaced repetition                                                                                                      | [Epic 6](../requirements/04_product-backlog.md#epic-6-puzzles-and-repertoire-training)           |
| F7  | Accounts              | Link Lichess / Chess.com accounts, download own games, ratings, FIDE profile                                                                                                  | [Epic 7](../requirements/04_product-backlog.md#epic-7-online-accounts-and-imports)               |
| F8  | Engines and downloads | Manage local engines; download engines, databases and puzzle sets on explicit user action                                                                                     | [Epic 8](../requirements/04_product-backlog.md#epic-8-engine-and-resource-management)            |
| F9  | Migration             | Copy an existing preview profile into stable Kingfisher on first stable launch; En Croissant (Tauri) import was removed by decision 2026-12-21 (users add databases manually) | [Epic 9](../requirements/04_product-backlog.md#epic-9-migration-from-en-croissant-tauri)         |
| F10 | Desktop integration   | Native menus, shortcuts, `.pgn` file association, deep links, single instance, window state, localisation, accessibility                                                      | [Epic 10](../requirements/04_product-backlog.md#epic-10-desktop-integration-and-personalisation) |

The detailed workflow inventory with test evidence per workflow is the
[parity checklist](../gpui/parity-checklist.md).

## Quality Goals

The top five quality goals, in priority order. Measurable scenarios are in
[Section 10](10_quality_requirements.md).

| Priority | Quality goal (ISO 25010)                   | Concrete meaning                                                                                                                                                                                                                                                                                            |
| -------- | ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1        | **Reliability: data integrity**            | User games, PGN files, databases and profiles are never lost or silently overwritten. Only Ctrl/Cmd+S and auto-save overwrite the opened file, and only atomically; Save As never overwrites; the Tauri profile is never read or modified.                                                                  |
| 2        | **Performance efficiency: responsiveness** | The board stays smooth while engines analyse: p95 drag frame time ≤ 16.7 ms at 60 Hz (judgement of GPUI's own 60 Hz pacing deferred, see [ADR-009](09_architecture_decisions.md)); launch and memory clearly better than the Tauri baseline (measured: warm launch 222 ms vs 618 ms, RSS 153 MB vs 321 MB). |
| 3        | **Functional suitability: parity**         | Every workflow of the Tauri app exists in the native app (or has an approved exception) before the default switches.                                                                                                                                                                                        |
| 4        | **Security and privacy**                   | Nothing downloads, connects or starts an engine without user action; tokens live in the OS keychain; deep links and single-instance forwarding reject untrusted input.                                                                                                                                      |
| 5        | **Maintainability: separable core**        | Chess, database, engine and account logic live in UI-framework-free crates with automated tests, so the UI can change without touching the core.                                                                                                                                                            |

## Stakeholders

| Role/Name                                     | Contact                                                       | Expectations towards the architecture documentation                                                                                                                                                                                                                     |
| --------------------------------------------- | ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Fork maintainer / product owner               | GitHub `martinotten`                                          | Overview of migration status, decisions and remaining gates; basis for the default-switch decision                                                                                                                                                                      |
| Contributors (human and AI coding agents)     | Pull requests, worktrees                                      | Clear building blocks (Section 5), runtime rules (Section 6) and cross-cutting concepts (Section 8) such as threading, saving and i18n, so changes respect invariants                                                                                                   |
| End users (chess players, coaches, preparers) | Issues, release feedback                                      | Indirect: their workflows and data safety drive the quality goals; they need no architecture knowledge                                                                                                                                                                  |
| Upstream project                              | `franciscoBSalgueiro/en-croissant`                            | Correct attribution (GPL-3.0, "Based on En Croissant by Francisco Salgueiro"); traceability of what was derived                                                                                                                                                         |
| Release / packaging owner                     | `.github/workflows/gpui-release.yml`                          | Deployment view (Section 7), identities, signing status and rollback paths                                                                                                                                                                                              |
| External service operators                    | Lichess, Chess.com, chessdb.cn, FIDE, encroissant.org, GitHub | Polite, identifiable clients (User-Agent `Kingfisher/<version> (repo)`), no unsolicited traffic                                                                                                                                                                         |
| Licensors of bundled assets                   | Piece sets, icons, fonts, sounds; optional ChessQ model       | Assets carry recorded notices; unlicensed assets are removed (3D Staunton, ADR-007); all 25 piece sets stay with the default changed to freely licensed Cburnett, and the PolyForm Noncommercial ChessQ model is an optional verified download (ADR-013; R-11 resolved) |

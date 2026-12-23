# Solution Strategy

The architecture is shaped by an incremental migration: a native Rust/GPUI
client is built next to the shipping React/Tauri client, sharing logic in
UI-framework-free crates, until it can replace the Tauri app without losing
user data or workflows.

## Technology Decisions

| Decision                                                                      | Rationale                                                                                                                                                              | ADR                                                                                  |
| ----------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| Native Rust desktop app built with GPUI 0.3.0 (exact-pinned)                  | Removes the web-view layer to improve responsiveness and memory use over Tauri; pinning makes framework upgrades deliberate.                                           | [ADR-002](09_architecture_decisions.md)                                              |
| Shared UI-framework-free crates as path dependencies, no root Cargo workspace | Keeps the existing Tauri build and lockfile layout valid while both clients share services; CI enforces the absence of `tauri`/`gpui` in shared crates.                | [ADR-003](09_architecture_decisions.md), [Section 5](05_building_block_view.md)      |
| Service-owned Tokio runtimes                                                  | GPUI's background executor is not Tokio; each async service owns its runtime and HTTP always runs through `run_in_tokio`, keeping the UI thread free of blocking work. | [ADR-004](09_architecture_decisions.md), [Section 6](06_runtime_view.md)             |
| DuckDB (`duckdb-rs`) with the `aixchess` extension                            | Keeps compatibility with existing database files and position search.                                                                                     | [Section 5](05_building_block_view.md), [Section 8](08_concepts.md)                  |
| UCI engines as external processes                                             | Any UCI engine works without bundling engines into the app; engines are never started implicitly.                                                                      | [Section 5](05_building_block_view.md), [ADR-012](09_architecture_decisions.md)      |
| `cargo-packager` 0.11.8 with per-channel identity                             | Produces native installers for all release targets from one configuration and keeps Tauri, preview and stable installations side by side.                              | [Section 7](07_deployment_view.md), [`docs/gpui/packaging.md`](../gpui/packaging.md) |

## Top-Level Decomposition

The system consists of shared Rust crates under `crates/` (`ec-domain`,
`ec-services`, `ec-db`, `ec-game`, `ec-accounts`, `ec-puzzles`, `ec-practice`,
`ec-i18n`, `ec-sound`), one native GPUI binary crate `apps/ec-gpui` and one
`Workspace` entity that owns pages, tabs, preferences, analysis, play, puzzles,
databases, accounts, catalog, updates, sound and launch inbox. Removed
`ec-migration` persistence types live in app modules (`layout_state.rs`,
`play_preferences.rs`, `practice_store.rs`, `session_store.rs`,
`profile_files.rs`); Tauri import/export was removed by ADR-014. The Tauri app remains the behaviour reference and the
shipping release until parity; it is removed with the default switch, with no
fallback window. Details are in [Section 5](05_building_block_view.md) and
[`GPUI-MIGRATION.md`](../../GPUI-MIGRATION.md).

## How Quality Goals Are Achieved

| Quality goal                           | Approach                                                                                                                                                                                                                                                                                                                                                                                                                         | References                                                                                                                                                                                                          |
| -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Reliability: data integrity            | Safe saving rule: Ctrl/Cmd+S and auto-save overwrite the opened file atomically in place with an external-change fingerprint; Save As is no-clobber; serialized PGN is re-parsed and compared before writing; session snapshots are written off the main thread in sequence order; profile stores use atomic temp + fsync + rename; the Tauri profile is never read or written; preview→stable migration is staged and verified. | [ADR-005](09_architecture_decisions.md), [ADR-011](09_architecture_decisions.md), [ADR-006](09_architecture_decisions.md), [Section 6](06_runtime_view.md), [Section 8](08_concepts.md)                             |
| Performance efficiency: responsiveness | UI state only on the GPUI foreground thread; blocking work via `cx.background_spawn`; per-service Tokio runtimes; analysis updates coalesced in a mailbox while preserving terminal results; results tagged with generation numbers so stale ones are dropped; measured p95 drag frame gate and launch/RSS comparison; 60 Hz pacing judgement deferred.                                                                          | [ADR-004](09_architecture_decisions.md), [ADR-009](09_architecture_decisions.md), [Section 6](06_runtime_view.md), [`docs/gpui/measurement-protocol.md`](../gpui/measurement-protocol.md)                           |
| Functional suitability: parity         | Native app built in parallel with the Tauri app; parity checklist of every workflow; deterministic PGN fixtures exported from TypeScript and compared in `tests/parity.rs`; acceptance tests mirror workflow gates; English fallback with 17 locale catalogs; React stays default until gates pass (no return to Tauri).                                                                                                         | [ADR-001](09_architecture_decisions.md), [`docs/gpui/parity-checklist.md`](../gpui/parity-checklist.md), [`docs/gpui/pgn-fixtures.md`](../gpui/pgn-fixtures.md), [`docs/gpui/acceptance.md`](../gpui/acceptance.md) |
| Security and privacy                   | Nothing starts an engine, downloads or connects without explicit user action; network kill switch; tokens in the OS keychain; deep links accept only the `import` host with an `http(s)` URL; single-instance requests require a random token and never invoke a shell; identifiable User-Agent; no telemetry client.                                                                                                            | [ADR-012](09_architecture_decisions.md), [ADR-006](09_architecture_decisions.md), [ADR-008](09_architecture_decisions.md), [Section 8](08_concepts.md)                                                              |
| Maintainability: separable core        | Chess, database, engine, account, puzzle, practice, i18n and sound logic live in UI-free crates with tests; CI checks shell independence and runs fmt/clippy/tests per crate; quality ratchets limit complexity and require coverage/mutation scores; one workspace entity keeps UI composition in one place.                                                                                                                    | [ADR-003](09_architecture_decisions.md), [Section 5](05_building_block_view.md), [`quality/README.md`](../../quality/README.md)                                                                                     |

## Organisational and Migration Strategy

- **Incremental migration with gates.** The React/Tauri app stays the default
  release until parity and the gates in
  [`docs/gpui/packaging.md`](../gpui/packaging.md#default-switch) pass; then it
  is removed (ADR-001). Remaining gaps and gates are tracked in
  [`docs/gpui/parity-checklist.md`](../gpui/parity-checklist.md) and
  [Section 11](11_technical_risks.md).
- **Separate identities per channel.** Preview keeps
  `io.github.martinotten.kingfisher-chess.preview` / `kingfisher-chess-preview://` / profile
  `kingfisher-chess-preview`; stable is Kingfisher with `io.github.martinotten.kingfisher-chess`,
  `kingfisher-chess://`, profile `kingfisher-chess`, package `kingfisher-chess` and `kingfisher-chess-v*`
  releases. This lets Tauri, preview and stable coexist and makes rollback
  possible without touching the old profile (ADR-006, ADR-008).
- **Manual stable releases and simple updates.** Stable packaging is
  manual-only via `workflow_dispatch`; the first stable releases are ad-hoc
  signed or unsigned, and `Check for updates` only opens the GitHub release
  page (ADR-010).
- **Small team and AI contributors.** Work happens in git worktrees and pull
  requests; commits stay local until pushed intentionally, and agents never
  approve or merge. CI quality ratchets from
  [`quality/README.md`](../../quality/README.md) hold new code to strict limits
  and prevent gates from being loosened.

# Architecture Constraints

Constraints that restrict design freedom. Most are consequences of the
migration setting: an existing GPL-3.0 Tauri application ships today, and a
native GPUI application is developed alongside it until it can replace it.

## Technical Constraints

| Constraint | Explanation | Where verified |
|---|---|---|
| Rust (edition 2024 for `apps/ec-gpui`), stable toolchain | The native app and shared crates are Rust. There is no root Cargo workspace; every crate and the app has its own manifest and lockfile. | [`apps/ec-gpui/Cargo.toml`](../../apps/ec-gpui/Cargo.toml), [`crates/`](../../crates) |
| GPUI and `gpui_platform` pinned to `=0.3.0` | Both dependencies are exact-pinned with `=`, so framework upgrades are explicit (ADR-002). `gpui_platform` enables `font-kit`, `wayland` and `x11`. | [`apps/ec-gpui/Cargo.toml`](../../apps/ec-gpui/Cargo.toml) |
| Desktop release targets | macOS arm64 (`aarch64-apple-darwin`), macOS x64 (`x86_64-apple-darwin`), Windows x64 (`x86_64-pc-windows-msvc`) and Linux x64 (`x86_64-unknown-linux-gnu`, X11 and Wayland). | [`.github/workflows/gpui-release.yml`](../../.github/workflows/gpui-release.yml) |
| DuckDB via `duckdb-rs` git revision | Databases use the bundled DuckDB crate from `duckdb/duckdb-rs` at a pinned git revision (`4acbea84…`) with `r2d2`, `chrono` and `appender-arrow`. The AIX extension is downloaded per target and bundled. | [`crates/ec-db/Cargo.toml`](../../crates/ec-db/Cargo.toml), [`scripts/prepare-aix-extension.mjs`](../../scripts/prepare-aix-extension.mjs) |
| UCI engines are external processes | Chess engines are user-installed or downloaded executables spoken to over UCI stdin/stdout, not linked libraries. UCI parsing uses a pinned fork of `vampirc-uci`. | [`apps/ec-gpui/Cargo.toml`](../../apps/ec-gpui/Cargo.toml), [`crates/ec-services/`](../../crates/ec-services) |
| Shared crates stay UI-framework-free | `ec-*` crates must not depend on `tauri` or `gpui`; CI rejects any such dependency in their tree (ADR-003). | [`.github/workflows/gpui-preview.yml`](../../.github/workflows/gpui-preview.yml) |
| GPL-3.0-only licence and asset licences | The repository and all shared crates are GPL-3.0-only. Bundled assets must have compatible licences; the non-free 3D Staunton set was removed from both apps (ADR-007). | [`LICENSE`](../../LICENSE), crate `Cargo.toml` files, [`apps/ec-gpui/README.md`](../../apps/ec-gpui/README.md) |
| Compatibility with existing profile formats and Tauri coexistence | The Tauri profile (`org.encroissant.app`) is never read or written; Tauri import/export was removed by decision 2026-12-21 (ADR-014). Existing preview profile JSON (`preferences.json`, `tabs.json`/layout, `databases.json`, `puzzles.json`, `practice/`) stays loadable via app persistence modules; preview→stable copy lives in `profile_migration.rs`. Upstream catalog hosts and the keychain service name are kept for now (ADR-008); preview and stable use distinct identities (ADR-006). | [`apps/ec-gpui/src/profile_files.rs`](../../apps/ec-gpui/src/profile_files.rs), [`apps/ec-gpui/src/profile_migration.rs`](../../apps/ec-gpui/src/profile_migration.rs), [`crates/ec-accounts/src/brand.rs`](../../crates/ec-accounts/src/brand.rs), [`docs/gpui/packaging.md`](../gpui/packaging.md) |
| Windows-1252/Latin-1 and UTF-8 PGNs | Existing PGN collections encoded in legacy Windows codepages must open unchanged. | [`apps/ec-gpui/README.md`](../../apps/ec-gpui/README.md) |
| OS credential store | Account tokens are stored through the `keyring` crate in the OS keychain, never in profile files. | [`crates/ec-accounts/src/credentials.rs`](../../crates/ec-accounts/src/credentials.rs) |
| Offline-first with explicit network use | Network access can be disabled in Settings; nothing downloads or starts an engine without user action (ADR-012). | [`crates/ec-accounts/src/network.rs`](../../crates/ec-accounts/src/network.rs), [`apps/ec-gpui/README.md`](../../apps/ec-gpui/README.md) |
| Packaging toolchain | `cargo-packager` 0.11.8 with a standalone `Packager.toml`; the version in `Packager.toml` must match `apps/ec-gpui/Cargo.toml`. | [`apps/ec-gpui/Packager.toml`](../../apps/ec-gpui/Packager.toml), [`.github/workflows/gpui-release.yml`](../../.github/workflows/gpui-release.yml) |

## Organisational Constraints

| Constraint | Explanation |
|---|---|
| Upstream attribution | The project is a fork of En Croissant by Francisco Salgueiro under GPL-3.0. The About dialog keeps the attribution "Based on En Croissant by Francisco Salgueiro"; the Tauri app, its publisher metadata and licence files remain upstream. |
| React/Tauri stays the default until gates pass | The native app is built next to the shipping Tauri app; React is removed only after parity and the release gates in [`docs/gpui/packaging.md`](../gpui/packaging.md#default-switch) are green (ADR-001). |
| Small team plus AI agents in git worktrees | Contributors (human and AI coding agents) work in parallel git worktrees and open pull requests. Changes are committed locally and are not pushed automatically; agents never approve or merge — a human approves and merges after green CI ([`quality/README.md`](../../quality/README.md)). |
| CI quality ratchets only tighten | Existing code is measured against a committed baseline; new code is held to strict limits. A baseline may only go down, coverage only up, and gate configuration may not be relaxed without a reviewed tooling change. |
| Stable releases are manual-only | `gpui-release.yml` publishes draft preview releases on `gpui-v*` tags. Stable (Tempozug) packaging runs only via manual dispatch with `channel: stable`; the Tauri workflow still owns `v*` tags and its updater feed. |
| First stable releases are unsigned | Signing/notarisation is deferred to a later version; macOS builds are ad-hoc signed, Windows/Linux builds unsigned (ADR-010). |
| No telemetry client | A settings toggle exists, but the GPUI app sends no analytics. |

## Conventions

| Convention | Rule |
|---|---|
| Formatting and lints | `cargo fmt --check` for shared crates and the app; `cargo clippy --locked --all-targets --all-features -- -D warnings` on Linux CI. |
| Tests | `cargo test --locked --all-features` per shared crate and `cargo test --locked` for `apps/ec-gpui`; acceptance and parity fixture tests are included in the app test run. |
| Fixtures | `tests/gpui/fixtures/pgn/cases.json` is exported from TypeScript with `scripts/gpui/export-pgn-fixtures.ts`; CI fails if it drifts. See [`docs/gpui/pgn-fixtures.md`](../gpui/pgn-fixtures.md). |
| New-code limits | Complexity ≤ 10, ≤ 50 lines per function, ≤ 400 lines per file, ≤ 10 imports per module; Rust without `unwrap`/`expect`/indexing outside tests; changed lines ≥ 90 % covered; mutation score ≥ 95 % ([`quality/README.md`](../../quality/README.md)). |
| Suppressions | Lint suppressions need a reason and are listed in the CI summary. |
| Documentation | Detailed migration and operations material lives in [`docs/gpui/`](../gpui/) (`README.md`, `parity-checklist.md`, `packaging.md`, `measurement-protocol.md`, `acceptance.md`, `pgn-fixtures.md`), [`GPUI-MIGRATION.md`](../../GPUI-MIGRATION.md), [`quality/README.md`](../../quality/README.md) and [`MUTATION-TESTING.md`](../../MUTATION-TESTING.md). |
| Cross-references | Requirements use their req42 identifiers (Epics, BG, QR, RISK); architecture uses ADR numbers, quality scenarios QS-n and risks R-n/TD-n. |

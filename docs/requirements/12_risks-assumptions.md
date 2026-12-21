# Risks & Assumptions

## Risks

| Id | Text | Probability | Damage Amount | Possible Measures |
|----|------|-------------|---------------|-------------------|
| RISK-1 | Data loss or corruption while migrating preview/Tauri profiles, tabs, decks or databases into Tempozug. | Medium | High | Staged, fsynced, hash-verified profile migration with `profile_migration.json`; preview profile never modified; Tauri import read-only and Tauri profile untouched; atomic writes and fingerprinted saves; real-profile migration rehearsal is a default-switch gate; rollback runbook in `docs/gpui/packaging.md#default-switch`. |
| RISK-2 | First stable releases are ad-hoc signed (macOS, not notarised) and unsigned (Windows/Linux), so users hit Gatekeeper/SmartScreen friction or distrust the installer. | High | Medium | State unsigned status clearly in release notes and docs; verify the first unsigned installers and ad-hoc `codesign` caveat on real runners; restore signing/notarisation in a later version; keep manual installer fallback. |
| RISK-3 | GPUI 0.3 churn or platform limitations (pinned version, macOS 60 Hz frame pacing, no spell-check API) block quality goals or require upstream fixes. | Medium | High | Pin `gpui`/`gpui_platform` `=0.3.0` (ADR-002); keep UI isolated in `apps/ec-gpui` and logic in UI-free crates (ADR-003); own frame-time recorder and baseline-relative data; defer 60 Hz pacing judgement (ADR-009); keep Tauri fallback until gates pass. |
| RISK-4 | Functional parity gaps are discovered late (spell-check, PGN token lexer/lexer fuzz parity, restored Play tabs are snapshots, folder import cannot read WebView storage). | Medium | Medium | Maintain the ranked gap list in `docs/gpui/parity-checklist.md`; automated fixture/unit/acceptance tests per workflow; close or explicitly waive gaps before the default switch; keep React as behaviour reference during the fallback window. |
| RISK-5 | "Tempozug" conflicts with an existing trademark or the domain/OAuth registration cannot be completed, forcing another rename. | Low | Medium | TMview trademark check before publishing signed binaries; keep all product literals in `brand.rs` and `configure-packager.mjs` inventories; documented one-time migration rules for identity values; pending maintainer actions before stable release/default switch. |
| RISK-6 | External APIs or hosts change or become unavailable (Lichess, Chess.com, chessdb.cn, FIDE, encroissant.org catalogs, GitHub releases API). | Medium | Medium | Identifiable User-Agent (`Tempozug/<version>`); network kill switch; retries, cancellation and clear errors; mock-HTTP tests; offline core features unaffected; catalog hosts kept per ADR-008 and own app profile/DB/PGN data stays local. |
| RISK-7 | Single maintainer is a bus factor for decisions, release gates, user-only actions and maintenance. | Medium | High | Extensive architecture/requirements docs, tests and parity checklist; AI agents work in parallel worktrees under review; upstream project and GPL source available; decisions recorded in ADRs and `docs/gpui`; keep local commits backed up to remote once approved. |
| RISK-8 | Upstream En Croissant diverges (behaviour, translations, catalogs, dependencies), making parity comparisons or future rebases expensive. | Medium | Medium | Fork separation with shared crate boundary; deterministic TS-exported PGN fixtures and parity checklist as compatibility contract; keep upstream attribution and translation sync; upstream hosts/keys kept for now (ADR-008). |
| RISK-9 | Performance on 60 Hz displays (GPUI 0.3 macOS frame pacing) fails user expectations even though raw p95 passes. | High | Medium | Record raw p95, paced p95 and missed frames plus `baseline-animate`; gate definition accepts 0 missed frames with paced p95 or raw p95 ≤ 16.7 ms; 60 Hz criterion deferred for first stable versions; later evaluate pacing patch or native 60 Hz monitor. |
| RISK-10 | Accessibility gaps (screen readers, IME, keyboard-only play, focus order) on installed builds. | Medium | Medium | Roles/labels/focus order unit-tested; keyboard-only and screen-reader checks (VoiceOver, Narrator, Orca) are explicit installed-build gates before the default switch; waive/close only with maintainer approval. |
| RISK-11 | Quality, coverage and mutation ratchets do not yet cover `apps/ec-gpui`/shared crates and `quality/baseline/rust.linux.json` is missing, letting regressions slip. | Medium | Medium | `gpui-preview.yml` runs fmt/clippy/tests on all crates and the app; parity and fixture/acceptance tests; create the Linux Rust baseline; extend ratchets to GPUI/shared crates before the default switch. |
| RISK-12 | The default Staunty piece set (CC BY-NC-SA 4.0) and the ChessQ vision model (PolyForm Noncommercial 1.0.0) restrict commercial redistribution of the bundled app, unlike the GPL-3.0 code. | Medium | Medium | Maintainer decision: switch the default to a freely licensed piece set and keep Staunty optional, offer the vision model as an optional download, or accept and document the restriction (see [architecture R-11](../architecture/11_technical_risks.md)). |

## Assumptions

| Id | Text |
|----|------|
| A-1 | Users accept an unsigned/ad-hoc first stable release and follow the release notes for the Gatekeeper/SmartScreen bypass. |
| A-2 | Preview users migrate via the automatic first-launch preview→stable profile migration, and preview remains an untouched rollback source. |
| A-3 | Tauri users can move data through the exporter snapshot or read-only folder import, and a real-profile migration rehearsal passes before the default switch. |
| A-4 | Upstream catalog hosts (`www.encroissant.org`, `db.encroissant.org`) stay available and compatible for engine, database and puzzle downloads. |
| A-5 | GitHub keeps redirecting old repository/release URLs after `martinotten/en-croissant` is renamed to `martinotten/tempozug`, so preview values can follow later. |
| A-6 | Lichess, Chess.com, chessdb.cn, FIDE and GitHub APIs remain stable and their rate limits permit normal interactive use. |
| A-7 | GPUI 0.3 is sufficient for the native app until the default switch, and the 60 Hz frame-pacing gate may be judged or fixed in a later version. |
| A-8 | The maintainer completes the user-only actions before the default switch: register `tempozug.app` and Lichess OAuth client `app.tempozug.desktop`, rename the GitHub repository, complete the TMview check. |
| A-9 | Bundled assets remain under their recorded licence notices and the non-free 3D mode stays removed; no new non-redistributable assets are added. |
| A-10 | One stable Tempozug release with Tauri kept as fallback is enough of a rollback window before React/Tauri are removed. |
| A-11 | Existing PGN files, DuckDB databases and profile stores remain compatible; legacy database conversion on a copy is sufficient. |
| A-12 | The M4 Max test machine and the Linux ARM64 Xvfb/software-Vulkan host are representative enough for the performance and smoke gates. |

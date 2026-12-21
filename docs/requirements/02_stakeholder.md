# Stakeholder

Stakeholders are listed by role first: requirements belong to roles, while the
person or group filling a role can change. The product is the native GPUI app
(preview and stable **Tempozug**) and the shared Rust crates; the shipping
React/Tauri app remains the behaviour reference and fallback until it is
removed; there is no planned return to Tauri (ADR-014). See
[`01_introduction_and_goals.md`](../architecture/01_introduction_and_goals.md#stakeholders)
for the architecture view of the same group.

## Stakeholder List

| Role | Person | Topic | Influence |
|---|---|---|---|
| Product owner / fork maintainer | GitHub `martinotten` | Backlog priority, migration scope, release gates, stable identity, sign-off for the default switch | Decides what is in scope, approves exceptions/waivers (e.g. deferred 60 Hz gate and signing), controls releases and the repository rename; can block or ship the default switch. |
| End user — club player | En Croissant users playing and practising chess | Analysis board, play against engines, puzzles, offline use, responsive UI, safe saving | Primary source of usability and performance quality goals; adoption decides whether the native app replaces Tauri. |
| End user — coach | Coaches preparing lessons and annotated games | Annotated PGNs, game reports, databases, repertoire files, image/board export | Drives Epic 1–2 workflows (comments, NAGs, reports) and data-integrity expectations (QR-2, QR-13); can reject parity gaps. |
| End user — opening preparer | Players building and drilling repertoires | Repertoire creation, Practice/Train and Build views, opening explorer, engine lines, practice decks | Drives Epic 2, 6 and 8 workflows; depends on database/AIX resources and FSRS schedule parity. |
| Existing En Croissant (Tauri) users | Users of the shipping Tauri app and the GPUI preview | Coexistence with Tauri, preview→stable profile copy, manual database opening with the Databases help note (no automatic Tauri import), rollback, identity (Tempozug) | Strong influence on the default switch: coexistence/rollback acceptance must pass before stable becomes default; practice decks/open tabs of exporter users are not carried over (ADR-014). |
| Contributors (human and AI coding agents) | Pull-request authors, worktrees, coding agents | Code changes in `apps/ec-gpui` and `crates/`, tests, parity checklist, docs | Implement features and tests; must respect architecture invariants (threading, saving, i18n, quality limits) and keep the parity checklist evidence current. |
| Upstream project | Francisco Salgueiro and `franciscoBSalgueiro/en-croissant` | GPL-3.0 licence, attribution ("Based on En Croissant by Francisco Salgueiro"), derived code and behaviour reference | Legal and community expectations; upstream changes may need to be tracked until the Tauri app is removed. |
| External API operators | Lichess, Chess.com, chessdb.cn, FIDE, encroissant.org catalog hosts, GitHub | Polite, identifiable clients (`User-Agent: Tempozug/<version> (https://github.com/martinotten/tempozug)`), rate limits, API compatibility, catalog hosting | Can rate-limit, change endpoints or deny traffic; catalog hosts are kept unchanged for now ([ADR-008](../architecture/09_architecture_decisions.md)). |
| Licensors of bundled assets | Piece-set, board, icon, font, sound and vision-model licensors | Licence compatibility and NOTICE files for bundled assets, sounds, icons, board images and the optional ChessQ model (embedded notices, downloaded after consent) | Can require removal of assets; the non-free Lichess Staunton 3D set drove the removal of 3D mode ([ADR-007](../architecture/09_architecture_decisions.md)); non-commercial pieces/model terms resolved in [ADR-013](../architecture/09_architecture_decisions.md). |
| Platform vendors | Apple, Microsoft, Linux distributions / desktop portal maintainers | Code signing and notarisation, installers, file associations, URL schemes, keychain, native dialogs/portal, GPU drivers | Gatekeeper/SmartScreen warnings, OS API changes and missing portal backends affect installability and installed-build acceptance; first stable releases are ad-hoc/unsigned by decision. |
| Translators / localisation community | Contributors to `src/translation/*.json` | 16 interface locales, shared React catalog keys, English fallback, GPUI-only string pairs for en/de/fr | Supply and maintain translations; missing translations fall back to English, and untranslated GPUI-only strings limit completeness. |
| Release / packaging owner | Maintainer operating `.github/workflows/gpui-release.yml` and `scripts/gpui/configure-packager.mjs` | Preview/stable channels, `EC_GPUI_CHANNEL`, per-target packaging, resources (AIX extension, sound; optional vision download not packaged), release notes | Controls how artifacts are built and published; stable is manual `workflow_dispatch` only until the gates are green. |

## Notes on Influence

- **Deciders:** the product owner/maintainer decides scope, waivers and the
  default switch; the platform vendors and external API operators effectively
  veto or constrain specific channels (signing, protocol registration, rate
  limits, hosted catalogs).
- **Veto by data safety:** Tauri users and end users can reject a release
  that risks their files or profiles. This is why data integrity is the top
  quality goal in [`06_quality-requirements.md`](06_quality-requirements.md)
  and why the Tauri profile is never read or written.
- **Legal boundary:** the upstream licence (GPL-3.0) and asset licensors set
  non-negotiable constraints on attribution and bundled assets.

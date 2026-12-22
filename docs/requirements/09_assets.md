# Assets

## Budget

- **Not specified.** The project is an open-source volunteer effort with no
  documented paid budget for development or maintenance.
- **Known or expected costs (deferred/pending):**
  - Apple Developer Program membership for Developer ID signing and
    notarisation — signing/notarisation was deferred to a later version on
    2026-12-21.
  - Windows code signing certificate/service — deferred together with
    signing.
  - No domain is needed: the bundle id and Lichess client id
    `io.github.martinotten.kingfisher-chess` use the GitHub account's namespace.
- Development hardware and CI run on existing resources (local machines and
  GitHub-hosted runners); no paid infrastructure is recorded.

## Time frame/final date

No fixed final date; delivery is milestone- and gate-based
([Roadmap](11_roadmap.md)). The migration plan was recorded and the GPUI
preview, shared crates and phase work landed on 2026-12-20 (history dates from
`git log`; quality gates were added 2026-12-19). The stable identity Kingfisher
was decided on 2026-12-22 (replacing an earlier name from 2026-12-20), and signing and the 60 Hz frame-pacing gate were
deferred on 2026-12-21. The date of the first stable release and of the
default switch depends on the open gates in the
[parity checklist](../gpui/parity-checklist.md#default-switch-readiness).

## Team members

- **Maintainer / product owner:** GitHub `martinotten` — product decisions,
  architecture, implementation review, release gates and user-only actions.
- **AI coding agents:** work in parallel work streams under maintainer review
  (analysis, code, tests and documentation); they never approve or merge.
- **Upstream En Croissant:** Francisco Salgueiro and upstream contributors —
  original React/Tauri application, translation catalogs and community
  catalogs, and the behaviour reference for parity.

Work streams and their topic areas are listed in [Teams](10_teams.md).

## External resources

| Resource                  | Use                                                                                              | Notes                                                                                                                                                                                                                                                        |
| ------------------------- | ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| GitHub Actions runners    | CI tests, quality gates and release packaging                                                    | Matrix in `.github/workflows/gpui-release.yml`: `macos-latest` (arm64), `macos-15-intel` (x64), `ubuntu-24.04` (x64), `windows-latest` (x64)                                                                                                                 |
| GitHub Releases and API   | Preview draft releases (`gpui-v*`), stable releases (`kingfisher-chess-v*`), update check source | `api.github.com` release list; check opens the release page only                                                                                                                                                                                             |
| GitHub repository         | Source hosting, issues, worktree-based branches                                                  | Rename `martinotten/en-croissant` → `martinotten/kingfisher-chess` pending; preview values stay on the old name until then                                                                                                                                   |
| External chess services   | Optional online features                                                                         | `lichess.org` API/OAuth, `explorer.lichess.org`, `tablebase.lichess.org`, `api.chess.com`, `chessdb.cn` (FIDE data via the Lichess API; `ratings.fide.com` only as browser link); all user-triggered and gated by the network setting                        |
| Upstream catalogs         | Engine, database and puzzle-set downloads                                                        | Hosts `www.encroissant.org` and `db.encroissant.org` kept for compatibility (ADR-008)                                                                                                                                                                        |
| Translation catalogs      | 16 locale JSON files from upstream `src/translation/` (en-US … zh-TW), embedded by `ec-i18n`     | GPUI-only strings use fallback pairs for en/de/fr                                                                                                                                                                                                            |
| Performance test hardware | Release-build performance gate                                                                   | Apple M4 Max (macOS 27.2.1, ProMotion 120 Hz and forced 60 Hz) per `docs/gpui/measurement-protocol.md`                                                                                                                                                       |
| Linux development host    | Headless smoke and acceptance runs                                                               | Linux ARM64 musl host with Xvfb and software Vulkan (llvmpipe)                                                                                                                                                                                               |
| Stockfish engine          | Local engine integration tests and performance protocol                                          | Protocol names Stockfish 17 (or the recorded binary); local integration test used Stockfish 11; tests otherwise use scripted engines                                                                                                                         |
| Bundled assets            | UI, board, sounds                                                                                | Tabler icons, board images, 25 piece sets (default Cburnett), Noto Sans Math and move sounds, each with its own notice/licence; optional ChessQ model is an explicit verified download with embedded notices (see [Constraints](07_constraints.md), ADR-013) |
| Lichess OAuth client      | Account sign-in on the stable channel                                                            | Client id `io.github.martinotten.kingfisher-chess`; registration pending                                                                                                                                                                                     |

# Teams

The product has a **single maintainer** as product owner and developer,
supported by AI coding agents. To shorten the migration, the maintainer split
work into parallel streams, each in its own git worktree and branch
(`gpui/stream-a`, `gpui/stream-b`, `gpui/stream-c`, `gpui/perf`). The streams
were merged into `master` on 2026-12-20; the branches are kept and are
fast-forwarded to `master` after each merge so the next task starts from the
current state. The upstream project is a
separate team and is not coordinated with the fork's day-to-day work.

| Team | Team Members | Feature |
|------|--------------|---------|
| **Maintainer / product owner** | PO: GitHub `martinotten`; AI coding agents as contributors | All epics (Epic 1–10), release gates and default-switch decision, architecture documentation, user-only actions (domain, OAuth client, repository rename, trademark check) |
| **Stream A** (`gpui/stream-a`) | Maintainer + AI coding agent | Performance and session writes: moving session snapshots and auto-save I/O off the UI thread, sequence-ordered session writes where the newest snapshot wins, missed-frame attribution with the baseline-animate scenario (commits `ac9edbce`, `cccbd362`, `82ce81fc`) |
| **Stream B** (`gpui/stream-b`) | Maintainer + AI coding agent | 3D removal and React-side changes: removing the non-free 3D board and piece mode from both apps, storing report WDL and hiding unlicensed 3D controls, React-side parity and cleanup (`c03cf754`, `302ff486`) |
| **Stream C** (`gpui/stream-c`) | Maintainer + AI coding agent | Identity and packaging: preview/stable channel switch behind `EC_GPUI_CHANNEL`, Tempozug stable identity, profile migration and packaging guards (`07985228`, `31cb7b1e`, `04a4659a`) |
| **Perf stream** (`gpui/perf`) | Maintainer + AI coding agent | Performance tooling: opt-in frame-time recorder, macOS perf script, one-command suite with aggregated protocol summary and gate-window diagnostics (`bb010f16`, `84a57451`, `0799b5a6`) |
| **Upstream En Croissant** | Francisco Salgueiro and upstream contributors | Original React/Tauri application used as behaviour reference, 16 upstream translation catalogs, community catalogs at encroissant.org; separate release (`v*`) and upstream roadmap |

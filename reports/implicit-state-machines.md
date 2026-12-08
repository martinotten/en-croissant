# Implicit state machines in En-Croissant

**Date:** 2026-12-08, rev. 2 · **Repo state:** `0edb953d` (master) · **Scope:** `src/` (TS/React) and `src-tauri/` (Rust)

**Rev. 2** applies the GPT-6.2 Sol review (`reports/implicit-state-machines-review.md`: request-changes — 13 blockers, 8 should-fix, 2 nits). Every claim below was re-verified against source; the review's findings are folded in, including six machines the first pass missed.

**Rev. 3** (2026-12-08) implements the five recommendations in code — see the Recommendations section for the pointers. The inventory itself still describes `0edb953d`; the deltas are: the game reducer (`application/game/lifecycle.ts` owns the pure transition table, all four live writes go through it, and `useGameTimer` is deleted), the exhaustive result-variant mapping contract, the puzzle session object (`usePuzzlesSession` owns playback and its runner), the conversion recovery contract (accept-idle-after-reload), and the analysis cancel cleanup (`analysis.rs` removes the registry entry after the body).

**Rev. 4** (2026-12-08) applies the GPT-6.2 Sol implementation review (`reports/implicit-state-machines-implementation-review.md`: request-changes — 4 blockers, 5 should-fix, 2 nits): puzzle playback and generation ownership, explicit-start-owned conversion busy flag, a committed-bindings freshness gate plus an end-to-end typed event-chain test, ownership-checked cancel-registry removal with a post-search cancel check, delete-result handling and unmount teardown for the puzzle session, wholesale hint-shape replacement, full idle reset on conversion recovery, and characterization tests for tab-retargeted deferred writes. The recommendation texts below reflect the current state.

**Rev. 5** (2026-12-08) applies the re-review of the rev. 4 round (same review session, verdict at `f37eee47`, appended to the implementation review): the puzzle generation ticket is invalidated when the session is replaced or discarded — a pending response can no longer undo Clear Session — idle conversion ignores late progress events entirely, the event-chain fixture is typed with the generated event type, and the Rust cancellation tests synchronize on engine milestones instead of fixed sleeps. The deferred originating-tab binding for game actions stays a tracked follow-up.

**Method:** Repowise index queries + targeted grep for `Status`/`State`/`Phase` unions, boolean and nullable fields, then every transition site read in source.

**Graphical version:** [`.archify/explainer-implicit-state-machines-20261208-121256/implicit-state-machines.html`](../.archify/explainer-implicit-state-machines-20261208-121256/implicit-state-machines.html)

## Counting rules

- **Entry** = one named lifecycle. Tightly coupled mechanisms that change together count as one entry (a _cluster_); its mechanisms are listed inside.
- **Representation** = the same machine written in two codebases. The game lifecycle is **one entry** with a frontend and a Rust representation, not two.
- **Write site** = a production-code expression that assigns the entry's state (atom `set`, field assignment, `setState`). Tests, initializers and reads are excluded.
- **Side** = frontend-only, cross-boundary, or backend-only.
- **Encoding** = `union/enum` (declared state union or Rust enum), `boolean` (flag-based), `nullable`, or `mixed` (two or more kinds cooperate).

## Summary

**20 entries: 14 frontend, 3 cross-boundary, 3 backend.** Encoding: 2 union/enum, 10 boolean, 1 nullable, 7 mixed.

| #   | Entry                            | Side  | Encoding | Write sites (production)         |
| --- | -------------------------------- | ----- | -------- | -------------------------------- |
| 1   | Practice phase                   | FE    | union    | 6 / 2 files                      |
| 2   | Puzzle session cluster           | FE    | mixed    | per mechanism (see §2)           |
| 3   | Tree `dirty` flag                | FE    | boolean  | 15 / 1 file                      |
| 4   | Tree report flag                 | FE    | boolean  | 1 setter / 3 callers             |
| 5   | Live-game port state             | FE    | mixed    | 9 updates / 1 file               |
| 6   | Database conversion              | FE    | boolean  | 10 / 5 files                     |
| 7   | App updater                      | FE    | boolean  | 2 / 1 file                       |
| 8   | Promotion pending move           | FE    | nullable | 7 / 2 files                      |
| 9   | Engine settings sync             | FE    | boolean  | 2 runtime / 2 files              |
| 10  | Engine analysis activation       | FE    | boolean  | bulk setter + per-engine toggles |
| 11  | Board editing session            | FE    | boolean  | mode toggles, 4+ sites           |
| 12  | Dirty-tab close                  | FE    | mixed    | 3 fields, gated callbacks        |
| 13  | Import modal guard               | FE    | boolean  | `loading`, several reset paths   |
| 14  | Collection copy/delete           | FE    | mixed    | `busy` + nullable `pending`      |
| 15  | Game lifecycle (FE + Rust)       | cross | union    | FE 4 / 3 files; Rust 7 / 1 file  |
| 16  | Progress and downloads           | cross | mixed    | FE 3; BE 2                       |
| 17  | Compaction and pool availability | cross | mixed    | FE 2; Rust entry states          |
| 18  | Engine turn / thinking           | BE    | boolean  | 5 / 2 files                      |
| 19  | `EngineProcess` running          | BE    | boolean  | 4 / 2 files                      |
| 20  | Analysis cancel registry         | BE    | boolean  | 4 / 1 file                       |

## Frontend entries

### 1. Practice phase — `src/state/atoms/practice.ts:46`

`PracticePhase = "idle" | "waiting" | "correct" | "incorrect"` in `PracticeState` (`:52`). Writers: `PracticePanel.tsx:99,135,149,418` and `Board.tsx:416,574` — **6 sites / 2 files**.

| Transition          | Trigger                                                                                                                                                                          | Writer                                                                              |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| → waiting           | start, rating, skip and correct auto-advance share this writer                                                                                                                   | `PracticePanel.tsx:149` (`newPractice`; shared paths at `:218-247,261-290,383-385`) |
| waiting → correct   | correct move played; may auto-advance without a manual rating                                                                                                                    | `Board.tsx:574`                                                                     |
| waiting → incorrect | wrong move played; notification, 500 ms pause, then tree navigation to the next node (`Board.tsx:429-435,686` → `tree.ts:296`); "Next" on `IncorrectPanel` selects the next card | `Board.tsx:416`                                                                     |
| → idle              | reset / no card left / stop                                                                                                                                                      | `PracticePanel.tsx:99,135,418`                                                      |

`PracticeState` carries optional fields on one object rather than per-phase type guarantees. `PracticeSessionStats` (`practice.ts:64`) is an accumulator riding the machine, not a machine.

### 2. Puzzle session cluster — `src/components/puzzles/`

One entry, five mechanisms — **not all inside one hook**, so no single comparable write total:

- **Completion** — `Completion = "correct" | "incorrect" | "incomplete"` (`src/utils/puzzles.ts:7`); written by `changeCompletion` (`usePuzzlesSession.ts:244`) and by `PuzzleBoard.checkMove` (`:95-96,118-121`), which also guards re-marking with the `ended` latch (below).
- **Playback** — `isPlayingSolution` + `solutionAbortRef` (`usePuzzlesSession.ts:170,177`); `abortSolution` (`:197`) is one off-switch, but `clearSession`/`confirmDelete` set playback false without aborting; `PuzzleSolutionControls.tsx:26-59` aborts, replaces the controller, and writes both playback and completion.
- **Timer** — `currentPuzzleTimerAtom: number | null` (`src/state/atoms/puzzles.ts:18`); `usePuzzleClock` derives `running` (`usePuzzlesSession.ts:138-145`); **8 setter expressions**: 7 in the hook (`:143,212,240,251,268,278,290`) + 1 in `Puzzles.tsx:103-105`. Elapsed time persists on change/unmount (`:95-119`).
- **Hints** — `nextHintShapes` (`puzzleSolution.ts:45`): none → circle → arrow → none. The _most explicit_ machine in the cluster: a central transition helper with the state inferred from shape contents.
- **`ended` latch** — `PuzzleBoard.tsx:58` suppresses repeat failure marking (`:118-121`), reset on success (`:98`) and on remount via the component key (`Puzzles.tsx:62-66`).

### 3. Tree `dirty` flag — `src/domain/tree/types.ts:88`

Clean ↔ dirty. **15 direct `dirty = true` expressions**, all in `src/state/store/tree.ts` (`:126,360,382,389,396,449,456,477,487,498,505,512,522,540,604`); cleared only by `save()` (`:116-120`). `reset` can also clear it and `setState` can replace it (`:107-120`; `src/domain/tree/tree.ts:6-10`). High count, one module — low risk (see Observations).

### 4. Tree report flag — `src/domain/tree/types.ts:134`

`ReportState = { inProgress: boolean }`, default `false` (`src/domain/tree/tree.ts:33`). One field assignment (`store/tree.ts:527-532`), but called through `ReportPanel.tsx:29-35,48-71`, `ReportModal.tsx:73-104` and `ProgressButton.tsx:42-54` — start, promise settlement, progress completion and cancel all reach it.

### 5. Live-game port — `src/application/game/liveGame.ts`

The frontend session that subscribes to game events. `LiveGameSnapshot.status` (`:14-17`) is a _representation_ of entry 15's Rust status, not a second machine. Inside `startLiveGame` (`:64-123`): **9 post-declaration updates** to `active`, `pendingMove`, `moveTimer`, `premoveTimer` (`:70-90,113-116`), implementing _move received → 150 ms coalesced flush → premove_; game-over cancels the batch (`:95-100`); the start-of-game snapshot read can finish the session immediately (`:102-110`).

### 6. Database conversion — `src/state/atoms/databases.ts:24`

`DatabaseConversionState { inProgress, totalGames, elapsedSeconds, … }` in sessionStorage (`:33-44`). **10 setter expressions / 5 files**: `App.tsx:241`; `AddDatabase.tsx:70,82`; `AccountCard.tsx:116,235`; `DatabasesPage.tsx:85`; `SelectedDatabasePanel.tsx:238,255,296,307` (legacy migration and adding PGNs). A local PGN import goes through both the page callback and the direct atom setter (`AddDatabase.tsx:65-90`; `DatabasesPage.tsx:83-98`).

The storage holds display metadata and a busy flag — **no job ID, checkpoint or reattachment mechanism**. The Rust call performs the import, emits progress and returns (`src-tauri/src/db/import.rs:31-69`); the frontend clears the flag in command callers' `finally` blocks. A reload might need reconciliation with an in-flight job; the code does not establish that work is resumable.

### 7. App updater — `src/components/root/useUpdater.ts:12`

`updateInProgress` ref: idle → checking → (update found? prompt → `downloadAndInstall` → `relaunch` | no-update | error notification) → idle (`finally`, `:34-36`). Two assignments, one hook — the cleanest entry here.

### 8. Promotion pending move — `src/components/boards/Board.tsx`

`pendingMove: NormalMove | null` + `PromotionModal.tsx`. `BoardMovePlan` is declared at `:357-360` and includes `none`; auto-queen requires `autoPromote` **and** no Ctrl (`:380-384`); `executeBoardMovePlan` (`:467-479`) routes to direct move or pending. **7 direct setters**: `Board.tsx:477,573,587,905` and `PuzzleBoard.tsx:141,145,185`.

### 9. Engine settings sync — `src/state/atoms/engineAnalysis.ts:117`

`synced` inside `tabEngineSettingsFamily` — a **policy toggle** (in-sync ↔ manual-override), borderline under the lifecycle definition. Runtime transitions: `EngineSettingsForm.tsx:184-198`; `OpponentForm.tsx:211-232` supplies two synthetic `false` values to a separate form and copies back only `go` and `settings`. Defaults and persistence: `engineAnalysis.ts:117-129`; consumption: `useEngineSettings.ts:25-46`.

### 10. Engine analysis activation — `src/state/atoms/engineAnalysis.ts`

Per-tab/per-engine `enabled` (`:117-129`), flipped by individual controls and the bulk `enableAllAtom` (`:151-163`). It drives subscriptions, scheduled searches and engine stop (`BestMoves.tsx:78-91,118-120`; `EvalListener.tsx:128-153,208-241`), with progress from events or request results (`engineProgressFamily`, `:19-22`). The separate global `loaded` selector can stop a local engine and remove its listener from the rendered set (`EngineSelection.tsx:21-30,72-75`; `EvalListener.tsx:82-98`) — the gating spans this entry and entry 19.

### 11. Board editing session — `src/state/atoms/boardView.ts:14`

`boardEditingFamily` (per tab). Import can open directly in editing mode (`ImportModal.tsx:80-93`); controls enter and leave the mode (`BoardControls.tsx:189`; `EditingCard.tsx:35`; `BoardAnalysis.tsx:48-54,181-198`); the mode changes move handling, legal destinations and premoves (`Board.tsx:322-325,373-375,936-940`; `BoardGame.tsx:66,75,89-99`).

### 12. Dirty-tab close — `src/components/tabs/BoardsPage.tsx:42`

Closing a dirty analysis tab: the parent records `pendingClose` and blocks further close requests (`:42-43,55-67`); `ConfirmChangesModal` owns `saving`/`saveFailed` with a retry path (`:24-25,37-61`); callbacks perform cancel / discard / forced close (forced close also kills engines and aborts the game, `BoardsPage.tsx:82-83`). States: idle → pending → saving → (failed → retry | saved → closed) | discard → closed. Distinct from the `dirty` bit (entry 3), which it consumes.

### 13. Import modal guard — `src/components/tabs/ImportModal.tsx:66`

`loading` guards both submit branches and the image import through `ImportImageButton.tsx:20-38`; multiple reset paths (`:111,128`); type switching and dismissal are gated while working (`:76-78`). App-owned lifecycle state, not a library fetch flag.

### 14. Collection copy/delete — `src/components/databases/useGameCollection.tsx:63`

Nullable `pending` request `{ file, ids, action: "copy" | "delete" }` (`:64-68`) + `busy` (`:63`); `run` wraps execution with notification and `finally` reset (`:83-96`); modal callbacks confirm or cancel (`:229-258,273-291`); `busy` gates execution and dismissal (`:334-339`). The action union is dispatch; the nullable request plus busy flag encode the lifecycle.

## Cross-boundary entries

### 15. Game lifecycle — one machine, two representations

**Frontend representation** — `GameState = "settingUp" | "playing" | "gameOver"` (`src/state/atoms/game.ts:67`, private to the module, per-tab atom). **Live write sites: 4, in 3 files**:

| Transition           | Trigger                                                             | Writer                                                                             |
| -------------------- | ------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| settingUp → playing  | game started (command response carries state)                       | `useStartGame.ts:84`                                                               |
| playing → gameOver   | Rust `GameOverEvent` (checkmate, timeout, resignation, abandonment) | `useLiveGame.ts:36`                                                                |
| playing → gameOver   | game aborted                                                        | `GameSidePanel.tsx:90` (after `tauriGameCommands.abort`; result `"*"` set locally) |
| gameOver → settingUp | new game                                                            | `GameSidePanel.tsx:107` (clears game id, clocks, tree)                             |

A fifth textual writer, `useGameTimer.ts:32,48`, **has no production caller** — its only callers are tests (deleted in rev. 3). Production flag fall is handled by Rust (`src-tauri/src/game/engine.rs:115-146` `tick_clock` → `GameOverEvent`). Readers: `useDeleteMove.ts:11`, `GameBoardControls.tsx:30`, `BoardGame.tsx:64`.

**Rust representation** — `GameStatus = Playing | Finished { result }` (`src-tauri/src/game/types.rs:57`), with `GameResult` / `GameEndReason` / `DrawReason` (`:62-87`). **7 direct status assignments, all in `controller.rs`** (`:273,331,336,345,354,365,424`; 8 including initialization at `:83`). Counting the triggers that call `end_game` instead: `engine.rs:103,127` and `manager.rs:220` — 9 across 3 files on that alternative metric. The first pass's "9 / 2" mixed both metrics.

Lifecycle details the first pass missed:

- **Registry**: the manager holds registered games and _removes_ them — `abort_game` removes the entry, signals shutdown and quits engines without writing `Finished` (`manager.rs:232-248`); `start_game` replaces a same-id game (`:33-38`).
- **Resignation** is wired: `manager.resign` → `end_game` → `GameOverEvent` (`:197-230`). **`DrawReason::Agreement` has no production path** (`types.rs:86` is its only occurrence).
- **Take-back** reopens a finished game (`controller.rs:273`) but then rechecks end conditions (`:276`) — it does not guarantee a final `Playing`.
- **Start rides a command response**, not events (`src/adapters/tauri/startGame.ts:16`).
- The normal UI requests take-back only while already playing (`GameBoardControls.tsx:29-35`; `useDeleteMove.ts:19-30`).

### 16. Progress and downloads — `src-tauri/src/progress.rs:9` + `src/hooks/useProgress.ts`

`ProgressItem { progress, finished }` with `ProgressEvent` pushes. **Backend: 2 store mutations** — insert in `update_progress` (`progress.rs:37`) and remove in `clear_progress` (`:58`). **Frontend: 3 local writes** in `useProgress` (snapshot `:10`, event `:18`, clear `:32`); `ProgressButton.tsx:37-54` additionally clears callers' local busy flags.

Producers differ by flow: engine download (`AddEngine.tsx:210-281`) and reference-database downloads use `ProgressEvent`; player stats and PGN conversion use separate events (`src-tauri/src/db/stats.rs:25-40`; `db/import.rs:49-67`; `AddDatabase.tsx:229-233`). The chess.com helper emits progress through an adapter that sets `finished: false` even at 100% (`src/adapters/tauri/accountDownloads.ts:27`); the account card sends completion after conversion (`AccountCard.tsx:123-148`). A `search_progress` listener exists with no in-repo producer (`DatabasePanel.tsx:159-178,234`; `DatabaseLoader.tsx:11-31`).

### 17. Compaction and pool availability — `src-tauri/src/db/pool.rs:109`

Distinct from conversion (entry 6). **Frontend**: `DatabaseCompactor` tracks `loading`/`error` and gates on open games (`SelectedDatabasePanel.tsx:412-465`). **Rust**: a tri-state availability — missing entry (create and insert `Some`), `Occupied(Some)` (serve the clone), `Occupied(None)` (explicit "being compacted" error); the entry guard is held during creation (`pool.rs:109-134`), removal after compaction (`pool.rs:136-141`; `src-tauri/src/db/maintenance.rs:42-64`).

## Backend entries

### 18. Engine turn / thinking — `src-tauri/src/game/engine.rs:61`

`engine_thinking: bool` (`controller.rs:37`) + `engine_task: Option<JoinHandle>` (`engine.rs:181`) + `shutdown_tx` watch (`controller.rs:35`). Guard: `engine_turn_is_claimable` (`engine.rs:61-69`). `game_loop` (`:173-244`) is a `tokio::select!` machine over shutdown / engine-task completion / move notification / clock tick. **5 production writes to `engine_thinking`**: `engine.rs:77,93,365,395` and `controller.rs:274` (take-back clears the claim); counting task-handle operations would add more (`engine.rs:181-225,237-239`). States: idle → claimed → move applied | abandoned | shut down.

### 19. `EngineProcess` — `src-tauri/src/chess/process.rs:12`

**4 direct assignments to `running` / 2 files**: `process.rs:106,113,119` and `commands.rs:218` — labeled as writes to `running`, not all lifecycle transitions. `commands.rs:218` handles a UCI `BestMove`; the EOF exit removes the registry entry (`:224-226`). Lifecycle: spawn → `init_uci` handshake → `go` → `stop`/`kill`. `set_options` clears cached search results even if the position is unchanged, and does **not** reset `running` (`process.rs:55-94`). `commands.rs:117` reuses an in-flight search when options and go-mode match.

### 20. Analysis cancel — `src-tauri/src/chess/analysis.rs:70`

`analysis_cancel_flags: DashMap<id, Arc<AtomicBool>>` — **4 mutation expressions**: insert (`:88-91`), `store(true)` (`:107-111`), cancel removal and success removal (`:208-210`). Cancellation is one-way for an entry; early errors can bypass cleanup (`:96-99,203-209`). Coordinates with `ProgressItem.finished`.

## Scope boundary — intentionally excluded

Applying the same leeway as entries 5 and 16 would also surface: **app startup/teardown** (init guard + pending cleanup, `App.tsx:137-150,204-218`), **debounced tree persistence** (queued writes + timer + flush, `src/adapters/session/treeSessionStorage.ts:6-35,39-53`), **account download → conversion → refresh** (`AccountCard.tsx:100-153,207-245` — a subflow of entries 6 and 16), **database batch cleanup** (one shared loading flag, `SelectedDatabasePanel.tsx:526-575`), and the **detached evaluation panel** (one nullable persisted engine ID, `boardView.ts:42`; `DetachedEval.tsx:25-41`; `BestMoves.tsx:59-60,95-100`). They are excluded by a stricter rule: a single busy/idle flag guarding one async call, with no multi-phase state or cross-component agreement. Basic display preferences and library-managed fetch flags are excluded likewise.

## Near misses (states that are not machines)

- `TabType`, `GoMode`, `dbType` (`databasePanel.ts:42`), `analysisTab` (`boardView.ts:36`), `reportType` (`boardView.ts:8`), `scoreTypeFamily` (`boardView.ts:10`) — classification or dispatch, no lifecycle.
- `BookAction { Selection | Polyglot | Skip }` (`src-tauri/src/game/book.rs:248`) — a decision enum.
- `GamePhases` (`src/utils/phase.ts:72`) — phase boundaries computed from board history, never stored.
- `Annotation` (`src-tauri/src/db/annotations.rs:75`), `Outcome` (`src-tauri/src/db/models.rs:32`), sort enums (`db/models.rs`) — value sets.
- Library fetch flags: react-table `isLoading` in the game tables; SWR in `DatabasePanel.tsx:159-178`.
- `PracticeSessionStats` — an accumulator, not a phase union.
- `OpponentSettings` / `PlayerConfig` — configuration shapes.

## Observations

1. **One machine, two representations, partial synchronization.** Start rides a command response; moves ride commands plus `GameMoveEvent`; finish rides `GameOverEvent`; abort is a registry removal plus a local UI write; the snapshot read reconciles at subscription start (`liveGame.ts:102-110`). The adapter retains only `result.type` (`src/adapters/tauri/liveGameEvents.ts:15-17`) and the application maps winner/draw **variants** (`liveGame.ts:58-62`) — Rust end _reasons_ already cross IPC inside `GameResult` (`bindings/generated.ts:521,529,533-535`). A new reason on an existing variant maps automatically; a new **variant** would need a frontend change. Existing coverage includes event and finished-snapshot cases (`useLiveGame.test.tsx:188,199`).
2. **Write counts alone mislead.** Tree `dirty` has 15 writes — all inside one store module; `GameController` has 7 — all inside one file. Risk concentrates where writes scatter across files and must agree: the frontend game atom (4 sites / 3 files), conversion (10 / 5), the puzzle cluster (mechanisms across 4 files).
3. **Boolean-heavy encoding.** 10 of 20 entries are flag-based; the only two unions are the most-trafficked lifecycles (practice, game). Flags are sound for two-state, single-module flows and wrong where phases must agree or survive reloads (conversion).
4. **Per-tab, mostly.** Most frontend machines are per-tab (`tabValue`/`atomFamily`); conversion uses one unkeyed atom and the updater one `RootLayout` ref (`RootLayout.tsx:60`) — cross-tab invariants are unchecked for those.
5. **Dead path inside a live machine.** `useGameTimer` has no production caller; the frontend flag-fall path exists only in tests. A test-only writer invites a false sense of coverage. Deleted in rev. 3.

## Recommendations — implemented (rev. 3–4)

1. **Game reducer (frontend atom).** Done: `src/application/game/lifecycle.ts` owns the pure transition table (`nextGamePhase`; unreachable cells are no-ops); the four live writes go through it via functional sets (`useStartGame.ts`, `useLiveGame.ts`, `GameSidePanel.tsx` abort/newGame), and `currentGameStateAtom` is typed by `GamePhase`/`INITIAL_GAME_PHASE`. The Tauri adapter boundary is untouched. `useGameTimer` is deleted — flag fall is Rust's `tick_clock`. The full 3×4 table is pinned by `src/application/game/tests/lifecycle.test.ts`.
2. **Contract test on result variants, not end reasons.** Done: `gameResultOutcome` is an exhaustive switch over `LiveGameResult` — a new Rust result _variant_ fails the build (verified with a temporary fourth variant, TS2366); a new end _reason_ maps automatically. `useLiveGame.test.tsx` asserts the atom lands in `"gameOver"` and the tree stores the outcome for all three variants. Rev. 4: the tripwire starts at the committed bindings, and a Rust-only change can leave them stale, so `cargo test` regenerates them and compares (`build_specta` freshness gate in `main.rs`), and `liveGameChain.test.tsx` drives typed `GameOverEvent`s through the real adapter, use case and hook.
3. **Puzzle session object.** Done: playback (`isPlayingSolution` + the abort controller) and the actual runner (`showHint`, `playSolution`) live in `usePuzzlesSession`; `clearSession`, `confirmDelete`, `selectPuzzle`, `loadPuzzleAt` and `generatePuzzle` all abort the running loop, and an aborted runner returns instead of clearing a newer run's playback flag. `PuzzleSolutionControls` is presentation-only. Per-puzzle sessionStorage data, per-tab timer atoms, per-position hint shapes and the `ended` latch are preserved. Pinned by `src/components/puzzles/tests/usePuzzlesSession.test.tsx`. Rev. 4: only the controller that owns the abort ref clears the playback flag — including after the final delay — superseded generation requests are invalidated by a ticket, and any action that replaces or discards the session (clear, delete, select, cached load, unmount) invalidates it too, so a pending response cannot undo Clear Session (rev. 5); an accepted replacement aborts any playback started on the old board, unmount aborts the runner, `confirmDelete` checks the command result before clearing the session, and hints replace the node's shapes wholesale through a dedicated `replaceShapes` action.
4. **Conversion recovery contract.** Decided: **accept-idle-after-reload**. The Rust import runs inside the command call with no job id, checkpoint or reattachment, so a reload orphans the job; `recoverConversionState` resets a persisted `inProgress` at startup and the conversion atom reads sessionStorage on mount (closes invariant S-22). A persisted phase becomes worth designing only when Rust exposes a resumable job. Rev. 4: explicit starts own the busy flag — `convert_progress` events only refresh display data while a job is busy (rev. 5: idle ignores them entirely, so a late event neither re-opens the orphaned job nor repopulates stale counts) — and recovery resets the whole state to `IDLE_CONVERSION_STATE`, because the retained metadata describes work no caller owns.
5. **Cancel cleanup.** Done: `analyze_game` removes the cancel-registry entry after the analysis body (async-block extraction); the four error-path tests assert the removal. The two pre-refactor removal expressions were on disjoint normal paths — the old cancel branch returned immediately after its removal, the success tail had its own — so the extraction consolidated them into one removal rather than fixing a same-invocation double removal. Rev. 4 made that removal ownership-checked (`remove_if` with `Arc::ptr_eq`, so a replaced same-id run keeps its own entry) and added a cancel check after the final search; the cleanup claim is scoped to completed futures — a dropped outer future skips the cleanup. The local two-state encodings (updater, `dirty`, cancel flags) stay as they are.

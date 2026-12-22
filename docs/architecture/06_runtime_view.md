# Runtime View

The scenarios below trace the interactions of the building blocks described in
[Section 5](05_building_block_view.md). All UI state and rendering run on the
GPUI foreground thread; blocking file/parse/network work runs on GPUI's
background executor, and service-owned Tokio runtimes handle engines, play,
catalog, updates, reports and accounts (ADR-004). Detailed workflow evidence
per scenario is tracked in
[`docs/gpui/parity-checklist.md`](../gpui/parity-checklist.md) and
[`docs/gpui/acceptance.md`](../gpui/acceptance.md).

## Startup and First Launch

```mermaid
sequenceDiagram
    participant M as main() / GPUI app
    participant PM as profile_migration stable only
    participant I as instance.rs
    participant W as Workspace
    participant P as preferences/profile
    participant S as session.rs
    participant L as LaunchInbox

    M->>M: perf::init_process(), parse CLI args
    opt stable channel (cfg gpui_channel_stable)
        M->>PM: prepare_stable_profile_on_startup()
        PM->>PM: if stable profile missing/empty and ec-gpui-preview exists:
        PM->>PM: copy known stores to staging, flush, verify, rename, write marker
        PM-->>M: Migrated / AlreadyInitialized / NoSource / OverrideSkipped
    end
    M->>I: forward(profile_dir, args, cwd)
    alt another instance owns instance.json endpoint
        I-->>M: ok = true -> this process exits
    else no running instance
        M->>I: InstanceServer::bind(profile_dir, inbox)
        I->>I: bind 127.0.0.1:0, write instance.json (port + random token)
        M->>L: attach address for forwarded args/URLs
    end
    M->>M: load window.json (window_state.rs), clamp to visible displays or center
    M->>W: Workspace::new(cx)
    W->>P: load preferences.json from channel profile dir
    alt first run: no preferences.json and no first_run_done marker, not perf
        W->>W: choose OS locale, show WelcomeState
        Note over W: User picks language/theme and "Start fresh" (no Tauri detection/import)
        W->>P: save preferences.json + first_run_done marker on Start fresh
    else existing profile
        W->>W: load puzzles, databases, engines, accounts stores
        W->>S: restore_session_from_dir(tabs.json)
        S->>S: rebuild tabs, trees, origins, layout, active tab
    end
    W->>L: attach_launch_inbox() polls every 60 ms
    M->>W: handle_launch_actions(initial_actions)
```

- The channel selects the profile directory (`ec-gpui-preview` for preview,
  `kingfisher-chess` for stable, `EC_GPUI_PROFILE` override). Only stable builds run
  the preview→stable copy; it never modifies the preview profile and writes a
  `profile_migration.json` marker. A failure is logged and leaves the stable
  profile untouched so the first-run welcome screen appears.
- Single-instance forwarding uses a loopback TCP listener, a random token in
  `instance.json` (mode 0600 inside a 0700 directory on Unix) and size/argument
  validation. A second launch exits after forwarding.
- The first-run welcome screen is gated by the absence of both
  `preferences.json` and the `first_run_done` marker. It only offers
  language/theme and **Start fresh**; there is no Tauri detection or import
  (removed by decision 2026-12-21).
- Session restore skips `tabs.json` while the welcome screen is open; after
  the welcome completes, `session_ready` enables debounced session writes.

## Opening a PGN File from the OS

```mermaid
sequenceDiagram
    participant OS as OS / second launch / drag-drop
    participant I as instance.rs
    participant L as LaunchInbox
    participant W as Workspace
    participant Ln as launch.rs
    participant BG as GPUI background executor
    participant C as Collection / ec-domain
    participant A as accounts runtime

    OS->>I: launch with path, file:// URL, deep link or forwarded args
    alt running instance
        I->>I: validate token, cwd, args, push RawLaunch to LaunchInbox, reply ok
    else first launch
        OS->>W: initial_actions parsed in main()
    end
    W->>L: inbox poll task drains every 60 ms
    L->>W: RawLaunch::Args or RawLaunch::Urls
    W->>Ln: parse_launch_args / parse_urls
    Ln-->>W: OpenFile(path) or ImportUrl(game_url) or Error
    alt OpenFile
        W->>BG: load_game(): Collection::open(path) + parse first game
        BG->>C: canonicalize, read PGN, fingerprint, parse tree
        C-->>W: Document(tree, collection, origin)
        W->>W: replace untouched New Tab in place, or add tab
    else ImportUrl
        W->>A: AccountsService::get_game_from_url(url, cancel)
        A-->>W: PGN text -> Tree::parse -> add_or_convert_new_tab
    else Error
        W->>W: show message in status line
    end
    Note over OS,W: Dropping .pgn files calls handle_dropped_paths -> load_game per file
    W->>W: recent files + preferences persisted, mark_session_dirty
```

- `launch.rs` accepts plain paths after optional `--`, `file://` URLs and the
  channel deep-link schemes (`encroissant-preview://`, legacy
  `encroissant://` for preview; `kingfisher-chess://` for stable) with only the
  `import?url=<http(s) game URL>` host handled. Platform URL callbacks
  (`on_open_urls`) push into the same inbox.
- Untouched New Tab documents are replaced in place; otherwise a new tab is
  added. Opening a file reads it asynchronously and never blocks a frame.

## Engine Analysis with Generations

```mermaid
sequenceDiagram
    participant W as Workspace (GPUI thread)
    participant AP as pages/analysis_panel
    participant A as ec_services::Analysis worker
    participant E as UCI engine process
    participant C as cloud/ChessDB HTTP
    participant R as retiring workers

    W->>W: analyse(): cancel previous, generation += 1
    W->>AP: analysis_start_enabled()
    AP->>AP: collect enabled local/remote engines for active tab
    AP->>AP: debounce 100 ms, verify (game, generation) and enabled
    AP->>A: Analysis::launch_with_go(path, fen, lines, options, go)
    A->>A: spawn worker thread + current-thread Tokio runtime
    A->>E: spawn, uci / isready / position / go
    loop UI poll every 50 ms
        AP->>A: next_event()
        alt pending evaluation
            A-->>AP: Evaluation { lines, raw } (newest coalesced snapshot)
            AP->>AP: drop stale if request != (game, generation)
            AP->>W: publish primary line, append logs, update runs
        else terminal
            A-->>AP: BestMove or Error
        end
    end
    Note over AP,C: Cloud and ChessDB engines run in parallel with local engines
    AP->>C: get_cloud_evaluation / get_chessdb_best_moves
    C-->>AP: typed lines guarded by generation and network_enabled
    W->>W: navigation or edit -> analyse()
    W->>A: cancel prior run, move join handle to retiring
    W->>AP: analysis_cancel_all(): cancel cloud tokens, cancel run analyses
    A->>E: watch cancel -> quit/kill and reap
    W->>AP: close tab / finish_analysis()
    AP->>A: analysis_shutdown() -> Analysis::shutdown()
    W->>R: join finished workers
```

- Engines are never started automatically: each tab/engine setting starts
  disabled and starts only after the user enables it (ADR-012).
- Every run captures `(game, generation)`; updates that no longer match are
  ignored even if a background task finishes late. Navigation cancels the old
  search, increments `generation`, and moves the cancellation/join handle to
  `retiring`.
- The `Analysis` mailbox coalesces intermediate evaluations (bounded raw UCI
  lines) while preserving the terminal `bestmove` or error after the last
  update. Dropping an `Analysis` sends cancellation and lets the detached
  worker reap the child; `shutdown()` cancels and joins synchronously.
- Cloud and ChessDB profiles use the same tab settings, network gate, cache,
  debounce (120 ms) and generation check; HTTP goes through `ec-accounts`.
- Closing a tab calls `refresh`, which cancels the previous analysis and
  increments the generation; play tabs also run `shutdown()` on their
  `PlayTab`.

## Save, Auto-Save and Save As

```mermaid
sequenceDiagram
    participant U as User / close / timer
    participant T as tabs.rs / autosave.rs
    participant BG as GPUI background executor
    participant S as save.rs
    participant FS as Filesystem
    participant DB as ec-db service

    U->>T: Ctrl/Cmd+S, auto-save debounce, or close/switch/quit flush
    alt database-origin tab
        T->>BG: execute_auto_save(Database)
        BG->>DB: write_db_game(path, game_id, pgn)
        DB-->>T: Ok or DbError -> update saved state or pause notice
    else file-backed tab
        T->>T: snapshot revision, canonical path, fingerprint, game index, tree
        alt manual Ctrl/Cmd+S or explicit auto-save
            T->>BG: execute_auto_save(File)
            BG->>S: save_in_place(path, expected, game_index, tree)
            S->>S: prepare_pgn: to_pgn -> Tree::parse -> semantic compare
            S->>FS: read current bytes, compare len/mtime/hash fingerprint
            alt file changed, read-only or legacy encoding mismatch
                S-->>T: ChangedOnDisk / ReadOnly / Encoding / Other
                T->>T: pause auto-save on tab, show notice with Save As / Overwrite
            else unchanged or explicit Overwrite
                S->>S: replace only game N bytes, preserve format/encoding/other games
                S->>FS: temp file in same dir, write, fsync, permissions, rename, fsync dir
                S-->>T: SavedFile with new fingerprint -> saved = revision
            end
        else explicit Save As (Ctrl/Cmd+Shift+S)
            T->>BG: save_as(path, tree)
            S->>S: prepare_pgn round-trip check
            S->>FS: temp file + fsync + persist_noclobber (never replaces)
            T->>T: canonicalize new file, capture fingerprint, update origin, add recent
        end
    end
    T->>T: persist preferences, mark_session_dirty, schedule next auto-save
```

- Saving is round-trip verified: `Tree::to_pgn` output is reparsed and
  semantically compared (tags, result, moves, comments, NAGs, variations)
  before anything is written.
- Ctrl/Cmd+S writes in place when the tab has a PGN file origin; untitled tabs
  and `.svg` exports prompt Save As. In-place saves are refused for symlinks,
  non-regular/read-only files, external changes, and characters a legacy
  encoding cannot represent; the UI offers Save As (UTF-8) instead.
- Auto-save is on by default, debounced at 1000 ms, and applies to file-backed
  and managed-database analysis tabs. Flushes before close, game switch and
  quit run the same save primitives on the background executor, show
  `Saving…`, and keep the tab open if a save fails (ADR-005).
- Save As uses `persist_noclobber` and creates only a new file; it never
  replaces an existing file or symlink. Database tabs use `write_db_game` and
  reload the database view after success.

## Tablebase and Explorer Lookup over HTTP

```mermaid
sequenceDiagram
    participant W as Workspace / tablebase page
    participant BG as GPUI background executor
    participant H as ec_accounts Http client
    participant RT as ec-accounts-http fallback runtime
    participant TB as tablebase.lichess.org
    participant AR as accounts runtime
    participant EX as explorer.lichess.org

    Note over W: Position changes or Analysis tab opens
    W->>W: eligible if <= 7 pieces, network_enabled, cache miss, not play/new tab
    W->>BG: timer 120 ms debounce, check generation and FEN
    BG->>H: get_tablebase_info(http, agent, fen, cancel)
    H->>H: ReqwestHttpClient send via run_in_tokio
    alt no current Tokio runtime (GPUI executor)
        H->>RT: fallback_runtime().spawn(request)
        RT->>TB: GET tablebase.lichess.org/standard?fen=...
    else inside owned runtime
        H->>TB: direct await
    end
    TB-->>H: JSON tablebase moves
    H-->>BG: TablebaseData
    BG->>W: if generation/FEN still match: cache (max 128), status Loaded
    Note over AR,EX: Database explorer runs on accounts runtime
    W->>AR: explorer.get_lichess_games / get_master_games with CancelToken
    AR->>EX: HTTP through NetworkClient (retry, rate limit, policy)
    EX-->>AR: opening moves/top games
    AR-->>W: apply only if explorer_generation/key still match
```

- GPUI's background executor is a plain thread pool/GCD, not a Tokio runtime.
  `ReqwestHttpClient` and `NetworkClient` wrap requests in `run_in_tokio`,
  which uses the caller's runtime if present and otherwise a shared
  `ec-accounts-http` multi-thread runtime. This fixes commit `0d6a163b`, where
  a tablebase (and FIDE) lookup from the GPUI executor panicked in reqwest's
  resolver (`there is no reactor running`) and release builds aborted.
- The tablebase card debounces 120 ms, caches results per FEN (128 entries),
  cancels when the position changes or the Analysis tab closes, and reports
  Settings → Network access disabled without making a request.
- The explorer cache/panel checks its explicit network flag and cancels via
  its own `CancelToken`; stale results are discarded by generation.

## Database Import and Position Search

```mermaid
sequenceDiagram
    participant W as Workspace / databases page
    participant DB as ec-db DbService
    participant RT as databases Tokio runtime
    participant Q as bounded progress channel
    participant FS as DuckDB files

    W->>W: user confirms Import PGN (files -> new database path)
    W->>W: create CancelToken, DatabaseJob state, progress counters
    W->>DB: spawn_progress_task(convert_pgn(files, dest, ... sink, cancel))
    DB->>RT: spawn on owned runtime
    RT->>FS: DuckDB create/open + parse/import PGN
    loop every 10k games and per file
        DB->>Q: DbProgressEvent::Convert { games, elapsed, name }
    end
    W->>Q: poll queue on background timer, update job progress on UI
    alt user clicks Cancel
        W->>DB: token.cancel()
        DB->>FS: stop at safe boundary -> DbError::Cancelled
        W->>W: finish_database_job(Cancelled), refresh list
    else completes
        DB-->>W: Ok -> finish_database_job(Done), select database
    end
    Note over W,DB: Position search runs search_position with its own CancelToken
    W->>DB: db.search_position(path, query, token)
    DB->>FS: query games + cached position stats
    FS-->>W: stats/games applied only if panel generation matches
    W->>DB: newer query or tab change cancels old token and bumps generation
    Note over W: Legacy conversion copies the SQLite source to a temp file first
```

- `spawn_progress_task` uses `ec_db::channel_sink(256)` and a queue drained on
  the GPUI background executor so the consumer never blocks a database worker.
  A test-only hook can cancel after a number of games.
- Each database operation is async on the `DatabaseService` owned runtime;
  blocking DuckDB work runs on Tokio's blocking pool inside `DbService`.
- Cancellation is cooperative via `ec_db::CancelToken`, returning
  `DbError::Cancelled`; imports and legacy conversion leave partial output in
  a temp/destination handled by the UI, while legacy source copies are used so
  the original SQLite file is never modified.
- Panel position searches and game queries carry generation counters; older
  results arriving after a newer query are ignored.

## Play Game Against an Engine

```mermaid
sequenceDiagram
    participant U as User (Play tab)
    participant PT as PlayTab (GPUI)
    participant PS as PlayService runtime + GameManager
    participant GM as ec-game game loop
    participant E as White/Black engines
    participant Q as GameEvent channel

    U->>PT: Start game (players, clocks, opening book, FEN)
    PT->>PT: build GameConfig, clear prior game, id = play-<tab>-<n>
    PT->>PS: manager.start_game(id, config, sink)
    PS->>GM: apply opening book, spawn engines, reset clock, start game_loop
    GM-->>Q: GameEvent Move/Clock/GameOver (bounded channel 256)
    GM-->>PS: initial GameState
    PT->>PT: phase Playing, flip board per human color
    loop poll every 10 ms
        PT->>Q: drain events into queue
        PT->>PT: apply Move/Clock/GameOver, play sounds, update clocks
    end
    U->>PT: click/drop move or type move
    PT->>PS: manager.make_move(id, uci) (or set_premove/cancel_premove)
    PS->>GM: validate turn, apply move, emit event, notify engine turn
    GM->>E: send position/go for engine moves
    E-->>GM: bestmove -> apply, emit Move/Clock
    U->>PT: take back / resign / draw / abort to setup
    PT->>PS: manager.take_back_move / resign / declare_draw / abort_game
    PT->>PT: close/new game/shutdown: abort_blocking()
    PT->>PS: manager.abort_game(id)
    PS->>GM: shutdown watch -> quit/kill/reap engines
```

- `PlayTab` owns a session slot; `PlayService` owns one multi-thread Tokio
  runtime and a shared `GameManager`. Engines are spawned only when the user
  starts a configured game; a game-over state includes the result and moves.
- Clock ticks are driven by `GameManager::tick_clock`; premoves are stored and
  applied when the opponent move recreates the turn, or cancelled through
  `cancel_premove` when the selection is cancelled. The premove field resets
  when a move is applied, on game over or on setup/close.
- Closing a play tab calls `PlayTab::shutdown` (abort if active), and workspace
  shutdown calls `shutdown_play_games` to abort every live session. Session
  persistence stores play tabs as reviewable snapshots; engines and live game
  sessions never resume after restart.

## Lichess OAuth Sign-In and Game Download

```mermaid
sequenceDiagram
    participant U as User (Accounts page)
    participant UI as AccountsState
    participant AR as accounts runtime
    participant S as AccountsService
    participant B as Browser
    participant CB as Loopback callback server
    participant L as lichess.org API
    participant K as OS keychain
    participant DB as Databases + ec-db

    U->>UI: Add Lichess account with login enabled
    UI->>AR: spawn account_add_submit future
    AR->>S: start_lichess_auth(username, cancel)
    S->>CB: bind loopback port, build PKCE S256 authorize URL
    S-->>UI: PendingLichessAuth auth_url
    UI->>B: open auth_url
    B->>L: user authorizes
    L->>CB: redirect with code and state (CSRF checked)
    CB->>L: exchange code + PKCE verifier for access token
    L-->>CB: access_token
    CB-->>S: PendingLichessAuth::wait() -> token
    S->>L: lookup account with token
    S->>K: CredentialStore::set_token(Lichess, username, token)
    S-->>UI: LichessSession
    UI->>UI: add session, write accounts.json (without secret), refresh databases
    U->>UI: Download games (remaining count from total - DB count)
    UI->>AR: spawn run_download(kind, username, remaining, cancel)
    AR->>S: download_lichess_games / download_chess_com_games
    S->>L: stream games PGN with progress events
    S-->>UI: progress via bounded channel, partial PGN on disk
    AR->>DB: convert_pgn into <username>_<suffix>.duckdb
    AR-->>UI: Done / Cancelled / Failed -> refresh databases and personal panel
```

- OAuth uses authorization code + PKCE with a loopback listener and CSRF state
  check; dropping or cancelling `PendingLichessAuth` aborts the callback
  server. Tokens are stored only in the OS keychain service
  `io.github.martinotten.kingfisher-chess.accounts` (ADR-017) and are redacted from Debug/session
  state; `accounts.json` stores only non-secret session metadata.
- Manual personal-access-token sign-in takes the same keyring path. Public
  downloads for an account without a stored token fall back to unauthenticated
  requests when supported.
- Downloads write into the profile's `databases/` directory, then import the
  downloaded PGN into a per-account DuckDB database with the last game
  timestamp as filter. Cancel signals both the network token and the database
  import token; progress is shown on the account card.

## Shutdown

```mermaid
sequenceDiagram
    participant U as User
    participant W as Workspace
    participant AS as autosave.rs
    participant A as analyses/engines
    participant P as play tabs
    participant DB as database jobs
    participant AC as accounts/downloads
    participant S as session/preferences
    participant I as InstanceServer

    U->>W: close window or Quit (Ctrl/Cmd+Q)
    W->>W: request_close(true)
    alt dirty auto-saveable tabs or saves in flight
        W->>AS: start_auto_save_flush(CloseAll)
        AS->>AS: save each eligible dirty tab off UI thread, show Saving…
        alt any save failed
            AS->>W: abort flush, keep window open with notice
        else all saved
            AS->>W: discard/confirm remaining dirty tabs
        end
    else clean tabs
        W->>W: window.remove_window()
    end
    W->>W: app on_app_quit hook
    W->>AS: cancel_auto_save()
    W->>W: finish_analysis(): cancel reports/search, shutdown Analysis, join retiring
    W->>A: shutdown() -> cancel watch, quit/kill/reap engine, join worker
    W->>P: shutdown_play_games(): abort_game per session
    W->>DB: shutdown_databases(): cancel panel fetches and active job token
    W->>AC: accounts.shutdown(): cancel downloads/db imports and pending auth
    W->>S: save dirty preferences.json, save window.json
    W->>S: write_session_now() -> tabs.json atomically (unless welcome open)
    W->>W: perf::finish(), InstanceServer dropped
    W->>I: stop listener thread, remove instance.json if token matches
```

- The close/quit request first flushes auto-saveable dirty tabs through the
  same background save path; a failed save aborts the close so no data is
  silently lost. Remaining dirty tabs trigger the explicit close dialog.
- `on_app_quit` then cancels pending background auto-save/session tasks, writes
  final preferences and window geometry, and writes the live session
  synchronously. Normal session writes are sequence-ordered, so a slower older
  background write that finishes after the quit snapshot is dropped rather
  than overwriting newer state (ADR-011).
- Analysis workers are cancelled and joined; play games abort and reap their
  engines; database panel requests and jobs and account downloads/imports are
  cancelled via their tokens. The single-instance listener stops and removes
  its endpoint file only when the token still matches its own.

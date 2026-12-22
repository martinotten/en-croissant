# ec-services

UI-framework-free engine and analysis services for En Croissant shells (Tauri,
GPUI and headless tests). The crate has no dependency on `tauri`, `specta` or
`gpui`; Tauri keeps its Specta DTOs and maps them onto these types.

## Game analysis report (`game_analysis`)

`analyze_game` is the shared "Generate report" service ported from
`src-tauri/src/chess/analysis.rs`. It runs one UCI engine over every position
of a game's main line, requesting MultiPV 2, forwarding saved engine options,
flagging sacrifices with `naive_eval`, optionally marking the first novelty
through an injected lookup, reporting progress and honouring cancellation.

```rust
use ec_services::game_analysis::{
    analyze_game, AnalysisOptions, AnalysisProgress, CancelToken, EngineOption, FnNoveltyLookup,
    GoMode,
};

// A synchronous lookup is enough for headless callers; shells with an async
// database implement the NoveltyLookup trait instead.
let lookup = FnNoveltyLookup(|fen: &shakmaty::fen::Fen| {
    Ok::<bool, std::convert::Infallible>(my_db.contains(&fen.to_string()))
});

let cancel = CancelToken::new();
let result = analyze_game::<_, _, std::convert::Infallible>(
    engine_path,
    GoMode::Time(500),
    AnalysisOptions {
        fen: initial_fen,
        moves: mainline_uci_moves,
        annotate_novelties: true,
        reference_db: Some(reference_db_path), // wire-parity field; lookup is injected
        reversed: true,
    },
    vec![EngineOption {
        name: "Hash".to_string(),
        value: "128".to_string(),
    }],
    cancel.clone(),
    |update: AnalysisProgress| {
        // e.g. publish update.progress (0..100) / update.finished
        Ok(())
    },
    Some(&lookup),
)
.await?;
```

Key API surface:

- `analyze_game(engine, go_mode, options, uci_options, cancel, progress, novelty)`
  returns `Result<Vec<MoveAnalysis>, GameAnalysisError<E>>`. `MoveAnalysis`
  carries `best: Vec<BestMoves>` (nodes, depth, score, UCI/SAN moves, multipv,
  nps), `novelty` and `is_sacrifice`. The `MoveAnalysis`/`BestMoves` DTOs use
  camelCase serde fields.
- `NoveltyLookup<E>` is the async injection point used by Tauri (`is_position_in_db`
  on the database service). `FnNoveltyLookup(F)` adapts a synchronous
  `Fn(&Fen) -> Result<bool, E>`. The first position whose lookup returns
  `false` is marked `novelty = true`; later positions are not queried. When
  `annotate_novelties` is true and no lookup is supplied, analysis fails with
  `GameAnalysisError::MissingReferenceDatabase`.
- `CancelToken` is a cloneable `Arc<AtomicBool>` wrapper (`cancel()`,
  `is_cancelled()`, `flag()`, `from_flag(Arc<AtomicBool>)`) so a shell registry
  can share it with its cancel command. Cancellation is honoured between
  searches and after the final search; the engine process tree is reaped.
- `progress` receives `AnalysisProgress { progress, finished }`: one
  `finished = false` update before each position (`i / total * 100`) and a
  final `progress = 100.0, finished = true` update.
- Engine option names/values containing line breaks (or an empty name) are
  rejected with `GameAnalysisError::InvalidOption` before the engine starts.
- `GoMode` (`PlayersTime`, `Depth`, `Time`, `Nodes`, `Infinite`) and
  `EngineOption` mirror the Tauri wire shapes; `GoMode::to_uci_string()` emits
  the `go ...` command. `MultiPV` is always forced to `2` (an existing entry is
  overwritten, otherwise one is appended); `UCI_Chess960` is sent from the
  detected castling mode and saved options are forwarded unchanged except
  `UCI_Chess960`.
- `build_analysis_fens(&Fen, &[String])` expands a FEN plus main-line UCI moves
  into `(position fen, move prefix, sacrifice flag)` entries (stopping before a
  game-over position), and `naive_eval(&Chess)` is the material/quiescence
  evaluator used for the sacrifice flag.

`GameAnalysisError<E>` distinguishes invalid FEN, chess position / UCI move
errors, engine spawn/IO/protocol errors, invalid options, cancellation,
missing reference database, and external progress/novelty errors (`E`). Tauri
maps these back to its existing `Error` variants.

### How GPUI should call it

1. Spawn the report on the owned Tokio runtime (the function is async and owns
   the engine process for the duration of the report). Pass a shared
   `CancelToken`; wire the cancel button to `token.cancel()`. Forward
   `AnalysisProgress` to the report progress UI.
2. Convert the returned steps and apply them to the document's tree:

   ```rust
   let steps: Vec<ec_domain::AnalysisStep> =
       report.iter().map(ec_domain::AnalysisStep::from).collect();
   let changed = tree.apply_analysis(
       &steps,
       ec_domain::ApplyOptions { show_variations: true },
   );
   ```

   (`impl From<&ec_services::game_analysis::MoveAnalysis> for ec_domain::AnalysisStep`
   is provided in this crate.)

3. When `changed` (or any analysis was applied), mark the document dirty so the
   normal save/close-confirmation path runs. The tree owns eval comments, NAGs
   and variations; the document owns the dirty flag.

Tauri's `analyze_game` is a thin wrapper: it maps the Specta DTOs into these
types, registers a `CancelToken` in `EngineRegistry`, supplies a `NoveltyLookup`
backed by `is_position_in_db`, forwards progress through `update_progress`, and
removes the registry entry on every exit path.

## Existing services

- `Analysis` (`src/analysis.rs`): non-blocking single-position UCI streaming
  analysis with a bounded mailbox (`start`, `launch`, `launch_multi`,
  `launch_configured`, `try_recv`, `cancel`, `shutdown`).
- `Report` (`src/report.rs`): non-blocking bounded-depth evaluation of a list
  of positions.
- `uci` (`src/uci.rs`): shared UCI info parsing, score inversion and formatting.
- `vision` (feature `vision`): board-image recognition.

## Tests

From the repository root (build with one job on constrained hosts):

```sh
NUM_JOBS=1 RUSTC_WRAPPER=/tmp/opencode/link.py \
  CARGO_TARGET_DIR=/tmp/opencode/tauri-target CARGO_PROFILE_DEV_DEBUG=0 \
  /root/.cargo/bin/cargo test -j1 --locked --manifest-path crates/ec-services/Cargo.toml
```

The suite includes scripted fake engines under `tests/game_analysis.rs` and
`tests/scripted.rs` covering options/MultiPV, reversed searches, novelty
lookups, progress, cancellation and error propagation.

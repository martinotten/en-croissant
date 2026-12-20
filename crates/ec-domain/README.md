# ec-domain

Pure Rust chess domain layer for En Croissant: the editable move tree, nested
annotated PGN parsing/export, navigation, move edits, and game-report tree
annotations. It intentionally has no UI, storage, or engine dependencies.

## Tree

`Tree` owns nodes rooted at a FEN (initial position by default), the selected
node, PGN tags and result. Main methods:

- `Tree::default()`, `Tree::from_fen(fen)`, `Tree::parse(pgn)`
- `fen()`, `legal_moves()`, `play(mv)` (SAN or UCI), `select(index)`, `back()`,
  `forward()`, `current()`, `nodes()`, `tags()`, `result()`, `to_pgn()`
- `set_comment`, `toggle_shape`, `clear_shapes`, `annotate`, `toggle_nag`,
  `promote`, `delete`

`Node` stores `san`, child indices (index 0 is the main line, later entries are
variations), `starting_comments`, `comments`, numeric `nags` and `fen`.
`nag_glyph(nag)` and `is_move_quality_nag(nag)` map NAGs to the React
notation.

## Game report annotations (`Tree::apply_analysis`)

The `analysis` module ports React's `getAnnotation`/`addAnalysis` logic without
any engine or IO dependency:

```rust
use ec_domain::{AnalysisStep, ApplyOptions, ScoreValue};

let steps = vec![AnalysisStep {
    best: vec![ec_domain::AnalysisMove {
        score: ScoreValue::Cp(-500.0),
        uci_moves: vec!["e2e4".to_string()],
        san_moves: vec!["e4".to_string()],
    }],
    novelty: false,
    is_sacrifice: false,
}];

let changed = tree.apply_analysis(&steps, ApplyOptions { show_variations: true });
```

Input types (`MoveAnalysisLike` is an alias for `AnalysisStep`):

- `ScoreValue::{Cp(f64), Mate(i32)}` — score from White's perspective.
- `AnalysisMove { score, uci_moves, san_moves }` — one engine line (the small
  subset of the engine report needed by the tree; `ec-services` converts its
  `MoveAnalysis` into this).
- `AnalysisStep { best, novelty, is_sacrifice }` — one main-line position.
- `ApplyOptions { show_variations }`.

Behaviour on the main line (matching React's `addAnalysis`):

- For each step, if `best` is non-empty and the node's position is not game
  over, the node's `[%eval ...]` comment markup is replaced with the React PGN
  form: `[%eval +0.50]`, `[%eval -5.00]`, `[%eval 0.00]` or `[%eval #3]` /
  `[%eval #-2]` for mates. Existing markup such as `[%clk ...]` and user text
  are preserved, and the comment round-trips through `to_pgn()`/`Tree::parse`.
- The trend annotation from `get_annotation` (`??`, `?`, `?!`, `!!`, `!`,
  `!?`) is added as its NAG (4, 2, 6, 3, 1, 5). A new move-quality NAG replaces
  existing move-quality NAGs (1..=6); other NAGs are kept. `novelty` adds the
  `N` NAG (146). NAGs are deduplicated and sorted by number.
- When `show_variations` is true and the step gets `??`, `?` or `?!` (and is
  not the root), the previous position's best line is appended as a variation
  under the parent node, up to 10 moves. An existing sibling with the same SAN
  (including either castling shape, which renders `O-O`/`O-O-O`) is reused and
  the PV is not extended; an unparsable or illegal PV token stops the variation.
- `get_annotation`, `get_win_chance`, `normalize_score`, `get_accuracy`,
  `get_cp_loss` and `annotation_nag` are public for shells that render
  evaluations/accuracy directly.

The React tests for `evaluation.ts` and the `addAnalysis` store tests are
ported as Rust tests in `src/analysis.rs`.

## How GPUI should call it (report → tree → dirty)

1. Run the report with `ec_services::game_analysis::analyze_game` (see
   `crates/ec-services/README.md`).
2. Convert and apply it to the document's tree:

   ```rust
   let steps: Vec<ec_domain::AnalysisStep> =
       report.iter().map(ec_domain::AnalysisStep::from).collect();
   let changed = tree.apply_analysis(
       &steps,
       ec_domain::ApplyOptions { show_variations: true },
   );
   ```

3. If `changed` is true, mark the document dirty (the tree has no dirty flag;
   the shell's document owns it) so save/close confirmation runs. Eval comments,
   NAGs and variations are then serialized by `tree.to_pgn()`.

## Tests

```sh
NUM_JOBS=1 RUSTC_WRAPPER=/tmp/opencode/link.py \
  CARGO_TARGET_DIR=/tmp/opencode/tauri-target CARGO_PROFILE_DEV_DEBUG=0 \
  /root/.cargo/bin/cargo test -j1 --locked --manifest-path crates/ec-domain/Cargo.toml
```

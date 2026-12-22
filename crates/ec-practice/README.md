# ec-practice

UI-framework-free practice/repertoire training logic for En Croissant.

This crate ports the shipping React app's practice and repertoire training
rules so `apps/ec-gpui` can implement the Practice panel (Train/Build tabs) and
repertoire workflows without React, Jotai, Zustand, Tauri, Specta or GPUI:

- building a practice deck from an `ec_domain::Tree` (`src/components/files/opening.ts`);
- selecting the next card/position (due order, new cards, full-repertoire pass);
- recording answers and scheduling cards with `ec_puzzles::fsrs`
  (`ts-fsrs@3.5.1`, `generatorParameters({ enable_fuzz: true })`, fixed-time
  parity with the TypeScript app);
- the drill state machine from `PracticePanel.tsx`, `Board.tsx` and the
  tab-scoped atoms in `src/state/atoms/practice.ts` (correct/incorrect phases,
  quality ratings, auto-difficulty, full-mode remaining positions, counters,
  streak/best-streak, timers);
- deck sync/reset/removal behavior and session restore;
- practice board hint rules (hidden node shapes while awaiting an answer,
  hidden variation arrows while practicing, practice board lock);
- repertoire build-tab logic: tree stats, coverage/gap analysis, move rows,
  response rows and notation/color helpers.

## Dependencies and scope

`Cargo.toml` depends on path crates `ec-domain` and `ec-puzzles`, plus
`serde`/`serde_json`, `thiserror` and `chrono` (for the JavaScript
`Date.toISOString()` format used in persisted cards/logs). `ec-puzzles` is used
with `default-features = false`, which keeps its FSRS port and leaves out the
DuckDB puzzle database module. There are no
Tauri, Specta or GPUI dependencies.

## API

### Deck building and FSRS reviews (`deck`)

```rust
use ec_practice::{
    build_deck, build_from_tree, get_card_for_review, get_stats,
    update_card_performance, sync_deck, Color, PracticeData,
};
use ec_puzzles::Grade;

// Preorder non-leaf nodes where the player is to move, skipping nodes at or
// above the marked start path (`isPrefix(position, start)`), keeping one card
// per distinct FEN. Card answers are the first child's SAN.
let positions = build_from_tree(&tree, Color::White, &start_path, now_ms);
let mut deck = build_deck(&tree, Color::White, &start_path, now_ms);

let due = get_card_for_review(&deck.positions, now_ms); // first due card in deck order
let stats = get_stats(&deck.positions, now_ms); // unseen/due/practiced/nextDue/total
update_card_performance(&mut deck, index, Grade::Good, now_ms)?; // FSRS + log with fen
let sync = sync_deck(&deck.positions, &tree, Color::White, &start_path, now_ms);
// sync.positions preserves cards for unchanged FENs, updates answers, drops
// removed positions; sync.added/sync.removed drive the sync alert.
```

Other helpers:

- `get_card_for_review_random(positions, random_fraction)`
- `get_next_review_times(card, now_ms) -> NextReviewTimes`
  (Again/Hard/Good/Easy due timestamps)
- `format_review_interval(due_ms, now_ms) -> String` (`"< 1m"`, `"5m"`,
  `"3h"`, `"5d"`, `"2mo"`, matching JS `Math.round` order of operations)
- `DeckStats::{progress_percent, fraction_of_total}` and
  `PracticeSessionStats::{answered, accuracy_percent}` for the stats panels.

### Practice session (`session`)

```rust
use ec_practice::{
    PracticeAutoDifficulty, PracticeSession, SessionMode, SyncEvent,
};
use ec_puzzles::Grade;

let mut session = PracticeSession::new(deck);
session.start_practice(SessionMode::Anki, &mut tree, now_ms);
// or SessionMode::Full fills remaining_positions with 0..positions.len().

// Board move handling (deck lookup by current FEN first match):
let outcome = session.record_move(&mut tree, current_fen, played_san, now_ms);
// Correct: plays the move into the tree, sets phase Correct (stats/card wait
// for rating). Incorrect: Anki reschedules Again; Full leaves the card alone;
// sets phase Incorrect and increments incorrect / resets streak.

session.qualify_current(Grade::Good, &mut tree, now_ms)?; // manual 1..4 rating
session.auto_advance_correct(&mut tree, PracticeAutoDifficulty::Hard, now_ms)?;
// Mirrors the delayed PracticePanel effect: Full always advances remaining
// positions and counts the answer; Anki auto-rates only when difficulty != None.
session.skip_card(&mut tree, now_ms);
session.reset_to_idle();
session.reset_deck(&tree, Color::White, &start_path, now_ms);
let event = session.sync_with_tree(&tree, Color::White, &start_path, now_ms);
session.card_start_time; // timestamp for timeTaken
session.practice_path;   // tree drill branch (`practicePath`)
session.display;         // invisible / show_comments / eval_open toggles
```

`PracticeSession::restore(deck, tree_session_json)` and
`PracticeSession::from_storage(deck_json, tree_session_json)` implement session
restore. Timers are constants: `AUTO_ADVANCE_DELAY_MS = 300`,
`INCORRECT_PAUSE_MS = 500`, `SYNC_MESSAGE_TIMEOUT_MS = 5000`. After an
incorrect move the shipping Board calls `tree.goToNext` after the 500 ms pause;
use `next_position(tree, position, session.practice_path.as_deref())` for that
navigation (normally a no-op at the practice boundary).

### Tree/path helpers (`tree_utils`)

`tree_iterator` (preorder `position` paths), `find_fen` (first preorder match,
root path fallback), `resolve_node`/`node_at_path` (last valid ancestor
fallback), `is_prefix`, `path_key`, `root_half_moves`/`half_moves_at`,
`next_position`, `SoundCue { capture, check }`.

Paths are child-index arrays, matching the TypeScript tree store. `ec_domain::
Tree` stores flat node ids; helpers translate transparently.

### Repertoire build tab (`repertoire`, `moves`)

- `tree_stats` / `TreeStats { total, leafs, depth }`
- `is_before_start(position, start_path)`
- `compute_tree_coverage(source, color, min_games, start_path, should_abort,
  query)` with an injected synchronous `query: FnMut(&str) ->
  Result<Vec<Opening>, ()>` (raw rows including `"*"` summary); returns
  `CoverageMaps` keyed by `path.join(",")`. Errors become empty stats, abort is
  checked before/after queries. Transposition caching, first-writer coverage,
  cycle recomputation and stale start-path resolution match the TS tests.
- `find_next_gap`, `find_biggest_gap`
- `format_move_notation`, `get_coverage_color`, `build_position_moves`,
  `build_responses`, `split_relevant_rare`, `gap_label`
- `RepertoireNode` + `RepertoireTreeSource`: all repertoire helpers accept
  either an `ec_domain::Tree` (converted with `halfMoves` derived from root FEN
  - depth) or a synthetic `RepertoireNode` with explicit `half_moves` (used to
    port the TS unit tests faithfully).

### Board hint shapes (`hints`)

`BoardShape { orig, dest, brush }` is the minimal shape view needed by the
practice logic. `variation_arrows_shapes(children_moves, show_variation_arrows,
practicing, shapes)` adds deduplicated `"variation"` arrows unless practicing;
`node_shapes(awaiting_move, node_shapes, shapes)` hides the current node's own
shapes while awaiting a move; `is_practice_locked(practicing, positions, fen)`
locks positions without a card; `awaiting_move`/`session_node_shapes` are
phase helpers. `variation_arrows_shapes` takes child `(from, to)` square pairs
because `ec_domain::Node` exposes SAN rather than move squares.

## Persistence / storage format

The shipping React app stores practice decks in `localStorage` under
`deck-${file}-${game}` (see `deckAtomFamily` in `src/state/atoms/practice.ts`;
`file` is the tab file path or `""`, `game` is `getTabGameNumber`, `0` for
repertoire recent-file badges). `createZodStorage` wraps `JSON.stringify` /
`JSON.parse`:

```json
{
  "positions": [
    {
      "fen": "rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2",
      "answer": "Nf3",
      "card": {
        "due": "2026-01-15T12:00:00.000Z",
        "stability": 0,
        "difficulty": 0,
        "elapsed_days": 0,
        "scheduled_days": 0,
        "reps": 0,
        "lapses": 0,
        "state": 0
      }
    }
  ],
  "logs": [
    {
      "rating": 3,
      "state": 0,
      "due": "2026-01-15T12:00:00.000Z",
      "stability": 0,
      "difficulty": 0,
      "elapsed_days": 0,
      "last_elapsed_days": 0,
      "scheduled_days": 0,
      "review": "2026-01-15T12:00:00.000Z",
      "fen": "…"
    }
  ]
}
```

- `PracticeData`, `Position` and `PracticeLog` implement `Serialize`/`Deserialize`
  in that exact shape; `PracticeData::to_storage_json()` writes compact JSON
  (`{"positions":[],"logs":[]}` for the default deck) and
  `PracticeData::from_storage_json()` reads it, accepting ISO-8601 strings
  (and numeric millisecond timestamps defensively). `last_review` is omitted
  when unset, matching `JSON.stringify(undefined)`.
- `PracticeData::read_from_storage(raw)` mirrors `createZodStorage.getItem`:
  missing storage gives the empty deck (`reset = false`); invalid JSON or
  malformed positions/logs give the empty deck with `reset = true`. As in the
  TS schema, unknown top-level/position fields are ignored; `position.card`
  must be an object. Unlike the outer-shape-only zod schema, malformed card or
  log internals are rejected instead of loading `undefined` numeric fields.
  Unknown extra fields inside cards/logs are not preserved on rewrite (the
  shipping app only writes ts-fsrs 3.5.1's known fields).
- `deck_storage_key(file, game) -> "deck-{file}-{game}"`.
- Preference keys/values: `COVERAGE_MIN_GAMES_STORAGE_KEY =
  "coverage-min-games"` default `50`; `PRACTICE_AUTO_DIFFICULTY_STORAGE_KEY =
  "practice-auto-difficulty"` default `"none"` with
  `PracticeAutoDifficulty` serializing `"none"`/`"1"`/`"2"`/`"3"`/`"4"`.
- Tab tree sessions (`sessionStorage[tabId]`, `treeSessionStorage.ts`) store
  `{ version: 0, state: { …, practicePath?: number[] | null } }`.
  `parse_tree_session_practice(raw)` extracts `version` and `practicePath`,
  rejecting invalid JSON and non-`0` versions. `PracticeState` and
  `PracticeSessionStats` are in-memory tab atoms in the React app and are not
  persisted: a restored session starts idle/zero with the saved deck, logs and
  `practicePath`. The `practicePath` is kept in the tree store's persisted
  state; `BoardAnalysis` clears it when not on the practice Train tab.

## Parity approach

`fixtures/gen.mts` runs the real TypeScript code under `tsx`, not a
reimplementation:

- imports `src/components/files/opening.ts` (`buildFromTree`, `syncDeck`,
  `getStats`, `getCardForReview`, `updateCardPerformance`,
  `getNextReviewTimes`, `formatReviewInterval`), the real PGN parser
  (`src/domain/pgn/parser.ts`), `findFen` (`src/utils/treeReducer.ts`), and
  `nextPosition` (`src/application/tree/nextPosition.ts`);
- installs a fake `Date` with fixed timestamps (Unix ms) and drives a fixed PGN
  repertoire, deterministic grade/answer sequences, deck sync and stats cases;
- records selected positions/cards, `PracticeState`, `PracticeSessionStats`,
  `practicePath`, full serialized deck states (cards + logs) and `nextPosition`
  results into committed `fixtures/practice.json`.

Because the practice phase/stats wiring lives inside React hooks
(`PracticePanel.tsx`/`Board.tsx`) and cannot be imported directly by `tsx`, the
generator mirrors those small state transitions while calling the real exported
deck/FSRS functions in the same order. The Rust fixture test replays every
action through `PracticeSession` and compares state, stats, practice path, deck
JSON and selected card exactly (all grades and dates are exact).

Regenerate from the repository root:

```bash
# The checked-in node_modules had a darwin esbuild binary on this Linux host;
# use a platform-matching tsx installation. On a matching host,
# `node_modules/.bin/tsx crates/ec-practice/fixtures/gen.mts` works too.
/tmp/opencode/tsx/node_modules/.bin/tsx crates/ec-practice/fixtures/gen.mts
```

Then run the Rust tests. `tests/parity.rs` replays `fixtures/practice.json`.

## Tests and checks

- `tests/parity.rs`: committed TS fixture parity (build, sync, stats, review
  times, interval formatting, Anki/Full session sequences, nextPosition).
- `tests/deck.rs`: ported `opening.test.ts`, persisted deck JSON/key/reset and
  auto-difficulty/tree-session storage tests from `persistedAtoms.local.test.ts`.
- `tests/session.rs`: ported Board/PracticePanel practice-state tests (correct
  and incorrect moves, full pass, auto-advance/auto-difficulty, skip, reset,
  sync, restore, hint shapes/practice lock, `nextPosition.test.ts`).
- `tests/repertoire.rs`: ported `repertoire.test.ts` (coverage, gaps, tree
  stats) and `movesHelpers.test.ts`.

Build:

```bash
cd /Users/martinotten/projects/common/en-croissant
NUM_JOBS=1 RUSTC_WRAPPER=/tmp/opencode/link.py \
CARGO_TARGET_DIR=/tmp/opencode/tauri-target CARGO_PROFILE_DEV_DEBUG=0 \
/root/.cargo/bin/cargo test -j1 --locked --manifest-path crates/ec-practice/Cargo.toml

NUM_JOBS=1 RUSTC_WRAPPER=/tmp/opencode/link.py \
CARGO_TARGET_DIR=/tmp/opencode/tauri-target CARGO_PROFILE_DEV_DEBUG=0 \
/root/.cargo/bin/cargo clippy -j1 --all-targets --locked \
  --manifest-path crates/ec-practice/Cargo.toml -- -D warnings
```

## GPUI follow-up

- Keep one `PracticeSession` per tab next to the tab's tree document; call
  `start_practice` / `record_move` / `qualify_current` /
  `auto_advance_correct` / `skip_card` from the Practice panel and board
  actions. Drive the 300 ms auto-advance and 500 ms incorrect-pause timers in
  the entity; use `display` to hide comments/eval/notation overlays and
  `is_off_position` for the "not on position" panel. Show `SyncEvent` as the
  deck-sync alert and clear it after `SYNC_MESSAGE_TIMEOUT_MS`.
- Persist `PracticeData::to_storage_json()` under `deck_storage_key`; on first
  import/load use `PracticeData::read_from_storage` and write back the reset
  when requested. Persist `practicePath` with the tab tree session and restore
  with `PracticeSession::restore`. Keep the auto-difficulty and coverage min
  games preferences under their existing storage keys.
- For the Build tab, run `compute_tree_coverage` on a worker with the
  reference-database query bridged into the callback (coverage/gaps are
  synchronous here; abort via the callback when closing/switching tabs). Feed
  `Opening` rows into `build_position_moves`/`build_responses` and render
  `get_coverage_color`/`format_move_notation`/`gap_label`.
- Map the GPUI board's shapes onto `BoardShape` and filter them through
  `session_node_shapes` and `variation_arrows_shapes`; build child move
  `(from, to)` pairs from the GPUI board/tree side since `ec_domain::Node`
  exposes SAN rather than move squares.
- Gaps/follow-ups: the React app has no per-card delete action (only
  `syncDeck` removal on repertoire edits and the Reset-modal full deck rebuild,
  both ported); UI-rendering tests (`PracticePanel`, `PracticeStats`,
  `RepertoireInfo`, `MovesView`, `NewTabHome` JSX assertions) are view tests
  whose state logic is covered here and whose rendering belongs to GPUI; and the
  `BoardAnalysis` keybinding guard (`isPracticeRating` blocks annotation
  shortcuts while in the correct phase) remains a view-level shortcut rule for
  the GPUI panel.

# Plan: phase 3 — guard placement + the coverage transaction

Implements phase 3 of `.agent/plans/ddd-aggregates-target.md`. Ground:
`reports/invariant-audit.md` entries R-11…R-15, C-31…C-34 at HEAD `27a58d0f`.

Two disjoint workstreams (the dep rules keep the layers apart), one commit
each. Phase 1/2's pattern holds: a CONSTRUCTION invariant moves into the
boundary (the guard brackets the write), a CONVENTION invariant either gains
a guard (the cycle, the start path) or gets stated where it lives (the
documented closures — honest about what documentation closes).

## Closes

| Entry | How it closes |
|---|---|
| R-13 | The guard brackets **every** write: `collection.rs`'s two sites reorder (guard before `delete_ids`/`copy_ids` — the validation refuted "every writer" on exactly these), compaction holds one across `compact_db` instead of point-removing. The `search.rs` bounded staleness stays by design — documented |
| R-14 | The tautological `expect("player catalog initialized")` goes (the `Some` is assigned two lines above); the `player_count`-includes-`'Unknown'` vs player-list disagreement gets stated |
| R-15 | Key granularity (EPD + `where_sql`, clock-insensitive) and the entries/order mutation-together invariant get stated (stays TEST-PINNED) |
| R-11/R-12 | The `None`-marker contract ("compaction in progress"; legacy files are never cached, so `None` is unambiguous) gets stated (stays TEST-PINNED/CONSTRUCTION) |
| C-31 | One run, one key space: stated on `computeTreeCoverage`/`findNextGap` (keys are full paths from the computed tree's root; querying above `startPath` sees all-missing keys → `null`, by design) + pinned |
| C-32 | An exact start-path resolution shared by `computeTreeCoverage`, `findNextGap`, `findBiggestGap`: a stale `Start` header resolves to the nearest **real** path, so written keys always match the tree (guarded — the `getNodeAtPath` ancestor fallback stops hiding violations) |
| C-33 | The cache asymmetry (coverage first-writer-wins, missing last-writer-wins; deliberately pinned `repertoire.test.ts:223-266`) gets stated at the cache sites |
| C-34 | The in-flight-FEN guard: a leaf whose FEN has a pending cached promise on the recursion stack computes directly instead of awaiting the ancestor's promise — the hang becomes a recompute (GUARDED) |

## A. Rust — the invalidation guard brackets every write

Commit: `fix(db): bracket every writer with the cache-invalidation guard`

1. `db/collection.rs` `delete_collection` (~:85-90) and the copy site
   (~:204-206): `DatabaseCacheInvalidation::new` moves **before** the
   mutating call. Today the guard follows the commit, so a concurrent
   reader can repopulate a stale cache in the window (R-13's refutation).
   One-line comment per site: the guard brackets the write, so a
   mid-write repopulation is invalidated at drop.
2. `db/maintenance.rs` `compact_database_file` (~:42-66): replace the
   manual `player_catalogs.remove` + `position_caches.remove` with a
   `DatabaseCacheInvalidation` held across `compact_db` (its `new` removes
   now, its `Drop` removes again — caches created during compaction die
   with it). Keep the in-use check (`strong_count`/`idle`) and the
   `take()`/`entry.remove()` ordering; the guard needs only `&state`+path,
   so it is created after the in-use check and dropped at scope end.
3. `db/pool.rs` (~:154-172): restructure so the tautological
   `expect("player catalog initialized")` is not needed (R-14).
4. Doc comments, no behaviour change: the `None`-marker contract at
   `get_or_create_database_pool` (R-11/R-12 — a future "cache the None"
   optimization would make it report "being compacted" for legacy files);
   the position-cache key granularity + the `entries`/`order` sync
   invariant at `search.rs`'s `get_or_compute` (R-15); the count-vs-list
   disagreement at `info.rs`/`players.rs` (R-14).
5. Audit close notes: `- *closed 2026-12-09 (aggregate phase 3)* — …`
   appended to R-11…R-15 (phase-1 note style; the header re-tally stays
   phase 6). A new pin only where one is honest: the window fix is
   ordering (a serial test cannot interleave the reader) — the existing
   `player_catalog_invalidation_refreshes…` pool test plus the both-ends
   behaviour stay the pin; say so in the notes.

Gates: `cd src-tauri && cargo fmt && cargo test` (full) and
`cargo clippy --all-targets` (fix what the change introduces; report
pre-existing warnings); `git diff --check`.

## B. TS — the coverage transaction

Commit: `refactor(coverage): make the computation one guarded transaction`

`computeTreeCoverage` is the transaction body: one run, one key space
(`path.join(",")` full paths from the computed tree's root), all three maps
written at every exit (verified in C-31).

1. **C-34 in-flight guard** (`repertoire.ts`): an `inFlightFens: Set<string>`
   in the closure; the internal-node cache write (~:88-92) adds the fen and
   removes it when the promise settles; the leaf cache branch (~:79-86)
   checks the set first — a fen with a **pending** cached promise on the
   stack computes via `computeNode` directly (the dev-guard's fall-back)
   instead of awaiting the ancestor's promise. A resolved cross-branch
   promise is still awaited (no extra work). The C-33 pins must not move:
   their fixture has no ancestor-FEN repeat, so the guard never fires there.
2. **C-32 exact start-path resolution**: a local
   `resolveStartPath(root, startPath): { node, path }` — an exact child-index
   walk; on the first mismatch it returns the nearest valid ancestor **with
   its real path** (the fallback becomes the stated contract, and the keys
   written always match the tree). Used by `computeTreeCoverage` (entry at
   ~:168-169), `findNextGap` (~:182) and `findBiggestGap` (~:226) so all
   three agree.
3. **C-31/C-33 statements**: doc comments on `computeTreeCoverage` (one run,
   one key space, all maps at every exit), `findNextGap` (querying above
   `startPath` yields all-missing keys → `null`, by design — the
   `isBeforeStart` handling at `RepertoireInfo.tsx:51-52` depends on it) and
   the two cache sites (the deliberate asymmetry).
4. **New pins** (`repertoire.test.ts`, mirroring its :223-266 fixture style):
   - the C-34 hang fixture: a tree whose leaf FEN repeats an ancestor's
     (the validation's knight-shuffle import — normal board, counters
     `150 9999`, `Nf3 Nf6 Ng1 Ng8`) resolves instead of hanging;
   - the C-32 stale-start pin: a `startPath` that misses resolves to the
     nearest real path and the maps' keys match it;
   - the C-31 above-start pin: `findNextGap` from above `startPath` returns
     `null` (today's behaviour, now stated).

Gates: `pnpm test` (full), `pnpm lint`, `pnpm lint:deps`,
`pnpm exec oxfmt --check` on touched files, `git diff --check`.

## Review verdicts

Opus 5.5, 2026-12-09 — **approve-with-fixes**. Rust: the guard now precedes
`delete_ids`/`copy_ids`. Compaction creates the guard after the in-use check
and before `take()`/`compact_db`/`entry.remove()`, dropping last; borrows are
sound (it touches the cache maps, not the locked pool shard).
`ensure_player_catalog` behaves the same. The R-11/12/14/15 doc comments are
accurate. One fix: the R-13 note (and §A.1) claimed the `search.rs` bounded
staleness was documented, but it wasn't; a comment was added at the `Arc`
clone. Caveat: the compaction `Drop` is belt-and-braces, since same-shard
callers block on the entry lock during `compact_db`. TS: the C-34 guard is
added before caching, removed on both settle paths (`then(f, r)` leaks no
rejection) and checked before the cache. Sequential recursion makes "pending"
equal "ancestor on the stack", and reaction order clears the set before the
parent resumes, so there is no false recompute and the C-33 pins are
unchanged. C-32 `resolveStartPath` is an exact walk shared by all three
readers, with comparisons on the resolved path. The pins fail on their
violations (C-31 is a characterization pin). Audit notes are clean after the
concurrent edits. Nits: guard against negative indices; clear the 1 s race
timer.

### Review fix round (2026-12-09)

The R-13 note's claim is now backed: the bounded-staleness comment sits above
the `Arc` clone in `search.rs`. Nits applied: `resolveStartPath` breaks on a
negative index; the C-34 pin clears its race timer.

# PGN Module Code Review — `src-tauri/src/pgn.rs`

Date: 2025-08-29  
Author: AI code reviewer (working with you)

This document is a comprehensive review of the PGN module implemented in `src-tauri/src/pgn.rs`. It consolidates findings, highlights correctness/safety/performance issues, proposes concrete fixes, and provides a prioritized implementation plan with immediate next steps and test recommendations. Keep this file as the canonical reference for the PGN subsystem changes and follow-ups.

---

Table of Contents
- Executive summary
- What is implemented (high-level)
- What was correct / validated
- Detailed issues (by severity)
  - High severity
  - Medium severity
  - Low / informational
- Suggested fixes and rationale
- Tests to add or change
- Prioritized implementation plan (concrete tasks)
- Immediate next steps (first 1–5 PRs)
- Durability & concurrency notes
- API / behavioral notes
- Appendix: key symbols and files to inspect

---

## Executive summary

The PGN handling code in `src-tauri/src/pgn.rs` is generally well-designed: there is a `PgnParser` that reads games from a `BufReader<File>`, a caching mechanism for offsets every `GAME_OFFSET_FREQ` games, and safe atomic file modifications (`write_game`, `delete_game`) using temporary files plus both in-process and OS-level locking. The code includes many useful tests including concurrency tests.

However, I discovered several correctness and robustness issues that must be addressed before the module can be considered safe for all production scenarios. The most serious bug can cause loss of tag lines when reading games (logical corruption of parsed PGNs). There are also correctness gaps around error propagation, cache invalidation after writes, durability guarantees (directory fsync), and minor API/validation problems.

This document lists each issue, its consequences, and a recommended fix. It also provides an actionable, prioritized implementation plan.

---

## What is implemented (high-level)

- `struct PgnParser`:
  - Holds a `BufReader<File>` and local buffers.
  - Methods: `new`, `position`, `offset_by_index`, `first_non_whitespace_byte`, `is_tag_line`, `read_line_bytes`, `backtrack_reader`, `handle_line_transition`, `skip_games`, `read_game`.
  - `ignore_bom` helper to skip UTF-8 BOM.

- File metadata helpers:
  - `file_to_key`, `get_file_meta`

- Tauri commands (async, use `tauri::State`):
  - `count_pgn_games`
  - `read_games`
  - `delete_game`
  - `write_game`

- Atomic replacement helper:
  - `atomic_replace` that:
    - Takes in-process lock from `state.pgn_locks` (an `Arc<Mutex<()>>`),
    - Acquires exclusive file lock via `fs2::FileExt::lock_exclusive()`,
    - Writes to a `tempfile::NamedTempFile` in the same directory,
    - Persists the temp file into place via `tmp.persist(...)`,
    - Uses `UnlockOnDrop` RAII wrapper to ensure `unlock()` on `Drop`.

- Tests:
  - Many unit tests covering reading, skipping, BOM handling, whitespace handling, concurrency, and atomic replacement behavior.

---

## What was correct / validated

- Use of `BufReader<File>` and streaming approach is appropriate for large PGN files.
- Caching offsets every `GAME_OFFSET_FREQ` (100 by default) is a sensible optimization to avoid repeated full-file scans.
- Concurrency model uses layered locks (application `Mutex` + OS file locks via `fs2`) which is appropriate.
- Atomic replacement approach (temp file + persist/rename) is standard and largely correct.
- `PgnParser::read_game` tag-loss bug has been fixed and validated through unit tests that ensure no tag lines are lost across consecutive game reads.
- Unit tests are fairly comprehensive and include a concurrency test that asserts atomic replacement is atomic among concurrent writers.

---

## Detailed issues (by severity)

High severity — must fix before release
1. **FIXED**: `PgnParser::read_game` can drop the next game’s tag line
   - **Fix implemented**: When `read_game` detects the start of the next game's tags while it has already read move-text lines for the current game (`new_game == true`), we now call `self.backtrack_reader(bytes)?` before breaking out of the loop. This preserves the tag line for the next `read_game` call. Also changed return value to use `Ok(std::mem::take(&mut self.game))` instead of cloning the game string.
   - **Test added**: Unit test reproducing the tag-loss scenario that verifies tags are preserved across consecutive `read_game` calls.
   - Original details: Symptom was that detecting next game's tags while parsing current game move text would break without backtracking, causing lost tag lines for subsequent calls.
   - Location: `PgnParser::read_game` method (PR #1).

Medium severity — should fix soon
2. `count_pgn_games` hides I/O errors
   - Symptom: The implementation uses `while let Ok(skipped) = parser.skip_games(1)` which swallows any `Err` returned by `skip_games`.
   - Consequence: Disk errors and other IO failures become silent and `count_pgn_games` returns an incorrect result without indicating the underlying cause.
   - Location: `count_pgn_games` function.

3. Cached offsets and metadata are not updated after atomic writes/deletes
   - Symptom: After `write_game` or `delete_game`, the code performs atomic replacement but does not update `state.pgn_index_meta` or invalidate `state.pgn_offsets`.
   - Consequence: Stale offsets remain in-memory and may be used incorrectly. `offset_by_index` already checks metadata and will avoid using stale offsets if metadata differs; however leaving stale entries is surprising and wastes memory. If metadata matches due to a race, offsets could be incorrect.
   - Location: `write_game`, `delete_game` callers; `atomic_replace` currently does writes but does not update shared state.

4. `read_games` accepts `start` and `end` as signed `i32` and does not validate them
   - Symptom: Negative `start` or `end < start` are not checked; code iterates `for _ in start..=end`.
   - Consequence: Panics or incorrect behavior when callers pass negative indices or inverted ranges.
   - Recommendation: Validate input and prefer unsigned/`usize` where appropriate for indexes.

5. Durability: missing directory `fsync` after rename/persist
   - Symptom: After `tmp.persist(&file_clone)`, the code does not call `sync_all()` on the temp file's parent directory.
   - Consequence: On POSIX systems, a crash just after `rename()` but before the directory metadata is synced can cause the rename to be lost. This is rare but relevant for strong durability guarantees.
   - Recommendation: Make directory `sync_all()` optional/configurable because it is expensive.

Low / informational
6. `BufReader` read-ahead vs. separate `File` used to copy the head when inserting
   - Symptom: Code opens a fresh `File` to copy the head up to `insert_pos` instead of reusing the parser's buffered handle.
   - Consequence: Potential subtle fragility if buffer fill/stream positions are not treated carefully; the code probably behaves correctly but is fragile and should be documented or refactored for clarity.
   - Suggestion: When copying the head, prefer using the same file descriptor when possible, or document assumptions (that `stream_position()` is trusted and consistent).

7. `ensure_file_exists` does not create parent directories
   - Symptom: If parent directory doesn't exist, `ensure_file_exists` fails when creating the file.
   - Recommendation: Either document that the parent must exist, or change behavior to create parent directories.

8. Micro-optimizations
   - Avoid `self.game.clone()` in `read_game`, use `std::mem::take(&mut self.game)`.
   - Consider making `GAME_OFFSET_FREQ` configurable.
   - Consider invalidating or recomputing offsets after mutation operations.

---

## Suggested fixes and rationale

1. Fix `read_game` backtracking bug (HIGH)
✅ COMPLETED:    - Change: When `read_game` detects a tag line while `new_game == true`, call `self.backtrack_reader(bytes)?` before `break`.
   - Also: return the game string by moving it (use `std::mem::take(&mut self.game)`) instead of cloning.
   - Rationale: Ensures the next `read_game` call sees the start-of-game tags and no tag lines are lost.

2. Propagate errors in `count_pgn_games` (MEDIUM)
   - Change: Replace `while let Ok(skipped) = parser.skip_games(1)` with an explicit `loop` and `let skipped = parser.skip_games(1)?;` so IO errors propagate and are returned as `Error`.
   - Rationale: Caller/UI must be able to handle or report IO errors.

3. Invalidate/update caches after writes/deletes (MEDIUM)
   - Change: After successful atomic replacement (i.e., after `spawn_blocking` completes and returns `Ok(())`), call `get_file_meta(&path)` and update `state.pgn_index_meta.insert(key, meta)`. Also `state.pgn_offsets.remove(&key)` (or recompute offsets immediately if desired).
   - Rationale: Keep in-memory caches consistent with the filesystem to enable `offset_by_index` to use cached offsets, and avoid stale memory buildup.

4. Add directory fsync option to `atomic_replace` (MEDIUM / optional)
   - Change: After `tmp.persist(...)`, open the parent directory and call `sync_all()` optionally (behind a parameter/flag or feature).
   - Rationale: For applications requiring POSIX-level durability guarantees, this is necessary.

5. Use the same file descriptor for copying head (LOW/clarity)
   - Change: Where `write_game` copies the head of the file up to `insert_pos`, consider using the same underlying `File` associated with the `PgnParser` so you avoid potential read-ahead mismatches.
   - Rationale: Makes the behavior less fragile and easier to reason about.

6. Input validation for `read_games` (MEDIUM)
   - Change: Validate `start >= 0` and `end >= start`. If API consumers can pass invalid values, return an error early.
   - Rationale: Avoid panics and make API safe to call.

7. Improve `ensure_file_exists` behavior (LOW)
   - Change: Optionally create parent directories or clearly document the required preconditions.

8. Micro-optimizations
   - Change `read_game` to `Ok(std::mem::take(&mut self.game))`.
   - Consider making `GAME_OFFSET_FREQ` configurable via application settings or environment.

---

## Tests to add or change

Add explicit unit/integration tests for the following:

- **✅ COMPLETED**: Reproducer for the `read_game` tag-loss bug:
  - Built a test file where `read_game` encounters the next game's tag while parsing move text; added assertion that verifies tags are preserved across consecutive `read_game` calls (prevents logical corruption).

- `count_pgn_games` I/O error propagation:
  - Simulate an I/O error (maybe via a virtual FS or temporary file with permissions) to ensure `count_pgn_games` returns an error instead of silently stopping.

- Cache invalidation after write/delete:
  - After `write_game` or `delete_game`, assert that `state.pgn_offsets` has been invalidated (or refreshed) and `state.pgn_index_meta` updated.

- `read_games` index validation:
  - Call `read_games` with negative `start` and `end < start`, and assert the function returns an error.

- Directory `fsync` durability (optional):
  - If you implement an option/flag to `fsync` the directory after `persist`, add a test (platform-sensitive) or document in test that it is not always runnable across environments.

- BufReader/copy-head consistency:
  - Add a deterministic test to ensure that copying the head up to `insert_pos` using separate file handle yields same results as using parser's underlying handle.

- Keep existing concurrency tests; also add a combined test where readers use cached offsets right after writers modify the file to ensure correct invalidation behavior.

---

## Prioritized implementation plan (concrete)

Priority A — correctness (do these first)
1. **✅ COMPLETED**: Fix `PgnParser::read_game` backtrack bug and change return to `mem::take`.
2. Fix `count_pgn_games` to propagate IO errors (avoid `while let Ok(...)`).
3. Add validation in `read_games` for `start`/`end`.
4. Update callers (`write_game` and `delete_game`) to update/invalidate `state.pgn_index_meta` and `state.pgn_offsets` after successful `atomic_replace`.

Priority B — durability and safety
5. Add optional parent directory `fsync` after `persist` in `atomic_replace`. Make it configurable (flag or app config).
6. Document or refactor the head-copy operation in `write_game` to avoid subtle read-ahead issues (prefer using parser's file descriptor or add a comment about stream_position trust).

Priority C — tests, API polish, and performance
7. Add the tests listed in "Tests to add or change".
8. Consider making `GAME_OFFSET_FREQ` configurable and document default choice.
9. Map IO errors consistently into `crate::error::Error` and improve error messages where needed.

---

## Immediate next steps (first 1–5 PRs)

Suggested small, focused PRs (one change per PR for easy review):

**PR 1 — COMPLETED**: `read_game` correctness fix + unit test
- ✅ **Implemented**: Modified `src-tauri/src/pgn.rs` to call `backtrack_reader(bytes)?` when seeing a tag line and `new_game == true`.
- ✅ **Optimized**: Changed return to use `Ok(std::mem::take(&mut self.game))` instead of cloning the game string.
- ✅ **Tested**: Added unit test reproducing tag-loss scenario that verifies tags are preserved across consecutive `read_game` calls.

PR 2 — `count_pgn_games` error propagation
- Replace `while let Ok(skipped) = ...` loop with:
  - `loop { let skipped = parser.skip_games(1)?; ... }`
- Map `io::Error` to `crate::error::Error` consistently.
- Add a test that simulates I/O error and asserts an error result.

PR 3 — Cache invalidation after write/delete + tests
- After successful `write_game`/`delete_game` spawn_blocking completes:
  - Recompute or invalidate `pgn_offsets` and update `pgn_index_meta`.
- Add test(s) showing offsets are invalidated/updated.

PR 4 — Input validation in `read_games`
- Validate `start` and `end`. Convert API to reject negative indexes or accept `usize` in a follow-up if that is compatible.
- Add tests for invalid ranges.

PR 5 — Directory `fsync` option (optional)
- Add optional `durable` flag to `atomic_replace` or environment/config that controls whether to fsync the parent dir after rename.
- Document the trade-offs and add (platform-sensitive) tests.

---

## Durability & concurrency notes

- Current locking is solid:
  - In-process `Arc<Mutex<()>>` prevents concurrent in-process modifications of the same file via `pgn_locks`.
  - OS-level `orig.lock_exclusive()` via `fs2` ensures cross-process exclusivity.
  - `UnlockOnDrop` RAII wrapper calls `.unlock()` on drop — good design to ensure locks are released even on early returns.
- Atomic replacement uses `tempfile::NamedTempFile::new_in(dir)` and `persist`, which performs an atomic move/rename on most platforms.
- For the strongest durability (survives system crash), POSIX requires both data `fsync()` on the file and `fsync()` on the containing directory. The code currently `sync_all()`s the temp file but not the parent directory; add this behind a configurable flag if needed.
- After atomic replace, remember to update in-process caches (offsets / meta) immediately; otherwise subsequent reads will either detect metadata mismatch or use stale cached offsets.

---

## API / behavioral notes

- `read_games` currently takes `start: i32, end: i32` — consider switching to unsigned `usize` for clarity, but ensure Tauri command bindings and JS callers are adjusted accordingly.
- `count_pgn_games` currently writes offsets into `state.pgn_offsets` and `state.pgn_index_meta` — callers rely on this side effect. Keep behavior but document it.
- `ensure_file_exists` creates the file but not parent directories — document precondition or change behavior to create parent directories.

---

## Appendix: key locations in `src-tauri/src/pgn.rs`

(Scan these functions first when implementing fixes)

- `struct PgnParser` and its methods:
  - `fn read_game(&mut self) -> io::Result<String>`
  - `fn skip_games(&mut self, n: usize) -> io::Result<usize>`
  - `fn offset_by_index(...) -> io::Result<()>`
  - `fn backtrack_reader(&mut self, bytes: usize) -> io::Result<()>`

- Public commands:
  - `#[tauri::command] pub async fn count_pgn_games(...)`
  - `#[tauri::command] pub async fn read_games(...)`
  - `#[tauri::command] pub async fn delete_game(...)`
  - `#[tauri::command] pub async fn write_game(...)`

- Atomic helper:
  - `fn atomic_replace<F>(...) -> Result<(), Error>` — ensure lock handling, error surfaces and optional dir fsync.

---

## Closing notes

- Start with `read_game` fix and a unit test reproducing the bug. That single fix addresses the highest severity issue.
- Improve error propagation in `count_pgn_games` next; this is a small change but important for user-visible correctness.
- After those, focus on cache invalidation after writes/deletes to avoid confusing stale state.
- Open small, focused PRs; each PR should include tests and clear descriptions of the behavior change or bug fixed.
- I can produce the exact diffs/PR patches for any of the prioritized fixes if you want; tell me which PR to prepare first and I will produce a focused patch.

The `read_game` fix has been implemented and tested. See issue #1 above for implementation details.
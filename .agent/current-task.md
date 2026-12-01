# Current task

## Goal
Add unit tests + mutation coverage where missing. Begin with Rust. Then verify mutation test coverage for all files where tests were added.

## Current state
- Rust coverage report (cargo-llvm-cov): TOTAL 48.30% regions / 47.52% lines. Needs LLVM_COV/LLVM_PROFDATA=/opt/homebrew/Cellar/llvm/23.1.6/bin/{llvm-cov,llvm-profdata}.
- src-tauri/src/db/search.rs — DONE. 27 tests (tests + command_tests). Coverage 95.07% regions / 96.66% lines. Mutation: 38 mutants, 30 caught, 0 missed, 8 unviable.
- src-tauri/src/engine/types.rs — DONE. 14 tests (serialization t/c shape, deserialization, round-trip, to_uci_string for all variants, PlayersTime::new, EngineOption). Coverage 100%. Mutation: 2 mutants, 2 caught.
- Lint-only changes (no tests): pgn.rs, game.rs, vision.rs, main.rs, Cargo.toml. Practice*.tsx pre-existing formatting-only.
- Full suite: 94 passed.

## Next steps
1. Next worst-coverage Rust file: db/models.rs, engine/process.rs, engine/uci.rs, fs.rs, main.rs, pgn.rs, progress.rs, puzzle.rs, sound.rs (all 0%); game.rs 0.74%; chess.rs 18.12%; error.rs 10.71%.
2. Then verify mutation coverage for every file where tests were added.

## Environment constraint
Sandbox denies writes outside repo and /tmp — pnpm fails; use node_modules/.bin directly. cargo-llvm-cov needs LLVM_COV + LLVM_PROFDATA env vars. cargo mutants runs via `node scripts/mutate-rust.mjs --file <path-relative-to-src-tauri> -- <test filter>`.

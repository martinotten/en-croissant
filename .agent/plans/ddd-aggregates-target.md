# Plan: push the unenforced invariants into aggregate boundaries

Ground: `reports/invariant-audit.md` (248 valid / 226 unenforced / 22 guarded, at
`0edb953d`, amended with the six-reviewer validation in `reports/validation/`) and the
aggregate analysis of 2026-12-08 (page
`.archify/explainer-ddd-aggregates-20261208-162844/ddd-aggregates.html`).

Aggregates land as **store boundaries plus pure write paths**, not Evans' rich objects:
one root per aggregate, every mutation through it, invariants checked at the boundary.
The 22 GUARDED entries (`tabValue`, `positionFromFen`, `tabSchema`, lexer exhaustiveness)
are the working enforcement templates.

## Target

| Aggregate | Root / key | Invariants |
|---|---|---|
| Game tree | tree store (`TreeState`) | T-1…T-23, C-39; P-16 ≡ T-23 |
| Tab and per-tab state | tab id | S-1…S-13, S-34, S-37, U-51…U-53 |
| Database file (Rust) | DB path key | R-1…R-26, R-48…R-51, U-41…U-45 |
| Live game (Rust) | `game_id` | R-9, R-33, R-34, R-36, R-43…R-47 (incl. the engine claim + book; the processes sit outside the lock, replies version-checked) |
| Engine session (Rust) | `(tab, engine)` registry entry | R-27…R-32, R-35, R-38…R-42 (R-27…R-30 = UCI published language behind a shared adapter) |
| Repertoire and practice | tree + DB + orientation | C-31…C-38, T-12, S-26 |

Not aggregates: persisted session (repository — S-20…S-36, U-50, U-53, U-54, U-61);
PGN document (anti-corruption layer — P-1…P-9, P-16…P-29).

Value objects own the unit and parity invariants: `TimeControl` (C-4…C-10, T-6, P-24,
U-58), `ScoreValue` (C-17…C-19, R-37/R-38), FEN `Position` (C-39, T-4/T-5/T-11,
R-7/R-19), Annotation/NAG (T-14/T-15, P-10…P-13), `TabId` (S-1/S-2), `RatingRange`
(C-26…C-28, U-41).

## Transaction-first reading (2026-12-09)

The `ddd-with-agents` wiki frames the aggregate as the transaction boundary (its
aliases include `Transaktionsgrenze`; Vernon: "aggregate is synonymous with
transactional consistency boundary"; Khononov: one aggregate per transaction,
commands enforce all rules in one place). Applied here:

- Each phase gives an operation its **transaction body**: pure, all-checks-then-apply.
  Inside one synchronous immer producer a throw rolls back; across Jotai atoms,
  stores and awaits there is none, so all-or-nothing is by construction there.
  Phase 1's `createChildNode` is the flagship transaction body.
- The audit's categories re-read through this lens: GUARDED ≈ the commit enforces;
  CONSTRUCTION ≈ the writer keeps it (move the checks into the commit); CONVENTION ≈
  no owner — nothing keeps it, so there is no command to put the check in;
  TEST-PINNED ≈ the commit test lives in CI.
- "One aggregate per transaction" re-derives the five process contracts as verdicts,
  each through Vernon's "whose job is consistency?" (S. 366–367) and Khononov's
  "can eventual data produce an invalid state?" (S. 91–92): U-50/S-33 = wrong split
  (one owner — publish takes the tree; S-33 only for preloaded tabs); S-14 = the
  transaction is suspended across the await (same user's job — capture the tab id,
  commit synchronously); C-1/T-5 = two sources of truth (one boundary owns the
  derivation); R-30/R-47 = eventual by design but the version is too weak (`turn`;
  an even-ply take-back preserves it) — generation counter on the game path, search
  id on the analysis path; U-47 = lost write from unordered completion (awaited,
  serialized writes).
- Structural verdict: the engine **claim** (`engine_thinking`, notify channel, book
  choice, `polyglot_max_ply`) joins the live-game aggregate; the engine *processes*
  stay outside the controller lock behind their own `Mutex`, replies checked against
  a version (`controller.rs:33-38`). R-46/R-47 show the current version (`turn`) is
  too weak. UCI is the engine's published language behind a shared adapter, not a
  shared kernel; the engine-session aggregate survives on the `(tab, engine)`
  registry side.
- Naming: the PGN document is a **factory** (constructs the whole tree aggregate,
  enforces all invariants at construction; T-23 = two factories diverging); the
  persisted session is a **repository + reconstitution** (one version contract, repair
  strategy for broken invariants — the theme-G casts); coverage maps are **projections**
  (derived, own transaction, eventual).

## Phases — one concern per commit, entries closed at their boundary

Gates per commit: `pnpm test` (full), `pnpm lint`, `pnpm lint:deps`, tsc, format check
on touched files, `git diff --check`. An entry closes when its invariant is enforced at
a boundary (audit category GUARDED) or pinned by a test that fails on the violation.

1. **Node-creation boundary (flagship).** One internal `createChildNode` in the tree
   store checking uniqueness (T-3), fen/halfMoves derivation (T-4/T-5), mainline
   ordering (T-7), move/san pairing (T-18) and legality (T-22) at once; `defaultTree`
   derives `halfMoves` with the parser's formula (T-23). Retarget the three writers
   (`makeMove`, the variation writer, the parser) onto it. Biggest single lever: it
   collapses the node-creation cluster (seven entries, T-22 counted narrowed) into
   one boundary. Detail plan (Opus-reviewed 2026-12-09):
   `.agent/plans/ddd-aggregates-phase1-create-child-node.md` — `createChildNode`
   lives in the domain layer (`src/domain/tree/tree.ts`), superseding "in the tree
   store" above; the dedup key is SAN, not geometry (castling).
2. **`TimeControl` value object.** Rename `TimeControlField.seconds` to
   `.milliseconds` or brand the type (C-4); the unit lattice C-4…C-10, T-6, P-24,
   U-58 becomes type-level. Detail plan:
   `.agent/plans/ddd-aggregates-phase2-time-control.md` — brands at the lattice
   boundary + one `toSeconds` site, the NaN guard (C-9) and the honest
   per-player TC factory (C-10). Implemented (`a9aa7053`, `fddf49a6`); the
    review's fix round added the persisted-settings migration (`5e533f40`).
    Verdicts in the detail plan.
3. **Guard placement + coverage transaction.** `DatabaseCacheInvalidation` brackets
   every mutator including compaction (R-13, R-14/R-15, R-11/R-12); C-31…C-34 compute
   in one run over one key space, with the in-flight-FEN guard for C-34. Detail plan:
    `.agent/plans/ddd-aggregates-phase3-guards-coverage.md`. Implemented
    (`56a52bf7`, `c08c9b5b` + review fix `2b821886`); verdicts in the
    detail plan.
4. **Tab and session boundaries.** Selection validity gates every per-tab access
   (S-1/S-2 via the `tabValue` pattern, S-9/S-10, S-14's tab-id capture); session
   hydration validates, seeds before publish, and honours one version contract
   (U-50, S-33, S-30…S-32).
    Detail plan: `.agent/plans/ddd-aggregates-phase4-tab-session.md` —
    publish takes the tree; boot re-pairs a dangling active; startGame's
    writes target the captured tab id. Implemented (`5f3e899b`, `db4948f9`,
    review fix `b15e4da0`); verdicts in the detail plan.
5. **Process contracts.** `publish` takes the tree (U-50/S-33 ordering); engine and
   book replies apply only if a generation counter (moves + take-backs) still matches,
   and the analysis path gets a search id per request (R-30/R-36/R-47); turn parity
   derived once (C-1/T-5); download writes awaited (U-47).
    Detail plan: `.agent/plans/ddd-aggregates-phase5-process-contracts.md`. Implemented
    (`168a4204`, `80560556`, `e4ba3fef`, `4847f913` + review rework
    `8dd4c057`); verdicts in the detail plan.
6. **Verify and document.** Re-tally the audit deltas; update
   `reports/invariant-audit.md`, `.agent/current-task.md`, `.agent/findings.md`.
   Detail plan: `.agent/plans/ddd-aggregates-phase6-verify-retally.md`.

## Execution

One phase per run, user picks the phase; the main agent reviews each phase's diff and
gate output before the next (the `chess-ts-split-target.md` pattern; a sub-agent in a
worktree is optional). Phase 1 first.

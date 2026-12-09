# Plan: phase 2 — the `TimeControl` value object and the unit lattice

Implements phase 2 of `.agent/plans/ddd-aggregates-target.md`. Ground:
`reports/invariant-audit.md` entries C-4…C-10, T-6, P-24, U-58 at HEAD `e0d1c3af`.

Phase 1's pattern: an invariant held by hand becomes type-level or
boundary-guarded. C-4's dev-guard names two moves — rename
`TimeControlField.seconds` to `.milliseconds`, or brand the type (`Ms`/`Seconds`).
This plan does **both, minimally**: honest names, a light brand at the lattice
boundary, and one conversion site. Brands erase to `number`, so Rust bindings,
string formatting and display math are untouched; `tsc` enumerates every miss.

## Closes

| Entry | How it closes |
|---|---|
| C-4 | `.seconds` → `.milliseconds` (the name stops lying); `Milliseconds`/`Seconds` brands turn every unpaired conversion into a type error (the audit's "no crash, no type error" break becomes one) |
| T-6 | `TreeNode.clock: Seconds`; `makeMove`/`makeMoves`'s `clock` argument is `Milliseconds`; the only division is `toSeconds` in the node boundary |
| P-24 | Same lattice: the PGN parser's chessops seconds wrap via `sec()` at the boundary; export reads `Seconds` |
| C-9 | `Number.isFinite` guard — `NaN` can no longer reach `ClockInfo.value` ("NaN:NaN" rendering is gone) |
| C-10 | The lying `parseTimeControl(x)[0]` gets an honest `TimeControlField \| undefined` factory; the downstream `if (tc)` guards now match the type |
| C-5…C-8, U-58 | **Stay** (conventions/grammar remain TEST-PINNED); U-58's "initial is seconds" pairing survives `formatTimeControl` formatting `toSeconds(...)` |

## Design

1. **New domain module `src/domain/time/timeControl.ts`** — the value object and
   the units. Domain may import domain/utils and chessops only (dep-gate rules);
   this module imports nothing:
   - `Milliseconds` / `Seconds`: branded `number` types over one `unique symbol`
     brand with distinct literal tags (mutually unassignable);
   - constructors `ms(n: number): Milliseconds`, `sec(n: number): Seconds`, and
     the single conversion `toSeconds(n: Milliseconds): Seconds` (the only
     `/1000` in the lattice);
   - `TimeControlField = { milliseconds: Milliseconds; increment?: Milliseconds;
     moves?: number }` — the type **keeps its name** (the VO; renaming it ripples
     for nothing) and `increment` keeps its name (it never claimed a unit — the
     type carries it);
   - `parseTimeControl(s): TimeControlField[]` moves here from `clock.ts` (the
     only string→VO factory, same regex/×1000 behaviour) plus
     `parseFirstTimeControl(s): TimeControlField | undefined` — the honest `[0]`
     (C-10; `""`/`"-"`/garbage → `undefined`).
2. **Brand the lattice** (tsc-guided; branded values flow freely into `number`
   sites, plain literals fail where a brand is expected):
   - `TreeNode.clock?: Seconds` (`src/domain/tree/node.ts:26`);
   - `createNode`/`createChildNode`'s `clock` option: `Milliseconds`, converted
     with `toSeconds` at the boundary — the conversion leaves `createNode`'s
     inline `/1000` (T-6/P-24, one site);
   - `makeMove`/`makeMoves`/`appendMove`'s `clock` argument: `Milliseconds`
     (`src/state/store/tree.ts`);
   - `whiteTime`/`blackTime` props: `Milliseconds` (`Board.tsx:102,528`);
   - `ClockInfo.value`: `Seconds`; `calculateProgress` computes
     `Seconds / toSeconds(tc.milliseconds)` (no inline `/1000`);
   - the PGN parser's `[%clk]` assignment (chessops seconds) wraps via `sec()`
     (`src/domain/pgn/parser.ts:107-108`); PGN export reads `Seconds` unchanged;
   - `appendBackendMoves`'s `Number(clock)` wraps via `ms(...)`
     (`src/components/boards/gameMoves.ts:21` — the backend `bigint` is ms);
   - `DEFAULT_TIME_CONTROL = { milliseconds: ms(180_000), increment: ms(2_000) }`
     (`src/state/atoms/game.ts:32`);
   - `startGame`'s `timeControl()` passes `control.milliseconds` to the Rust
     `TimeControl` (`initial_time: u64`, ms — **Rust untouched**; the brand
     erases at the invoke boundary); `formatTimeControl` formats
     `toSeconds(control.milliseconds)` (U-58's seconds-string pairing);
   - `TimeInput`'s `value`/`setValue` become branded (ms in, ms out); its
     internal display math (`/1000`, `×60` per `TimeType`) is presentation and
     stays;
   - `OpponentForm.tsx`'s four `.seconds` / four `.increment` sites rename
     mechanically.
3. **Guards (C-9/C-10):** `Number.isFinite` on both `ClockInfo.value` sites in
   `getClockInfo`; `parseFirstTimeControl` replaces the `[0]` indexing at
   `clock.ts:92,97`. Runtime behaviour changes nowhere else.
4. **Test surface:** fixture literals get `ms()`/`sec()` wraps (tsc-guided); the
   15 `clock.test.ts` tests keep their expected numbers (units are unchanged —
   only names and types move). New pins:
   - `toSeconds(ms(180_000)) === 180` — the lattice's single site;
   - `NaN` whiteTime → `ClockInfo.value === undefined` (C-9);
   - `parseFirstTimeControl("-")`/`("garbage")` → `undefined` (C-10).
   Must-not-regress: `store.test.ts` "makeMove stores the clock in centiseconds"
   (180000 → 180), `startGame.test.ts:89` (header formatting), the clock.test.ts
   suite, `useStartGame.test.tsx`'s `BigInt(180000)`.

## Behaviour changes (explicit)

- `ClockInfo.value: NaN` becomes `undefined` (C-9) — the clock renders empty
  instead of "NaN:NaN"; nothing else renders differently.
- `TimeControlField.seconds` → `.milliseconds` (a rename: every consumer moves;
  no value changes).
- Everything else is type-level: brands erase, `parseTimeControl` produces the
  same numbers, Rust and PGN bytes are unchanged.

## Gates and commits

Gates per commit: `pnpm test` (full vitest), `pnpm lint` (tsc + oxlint),
`pnpm lint:deps`, `pnpm exec oxfmt --check` on touched files, `git diff --check`.

1. `refactor(time): brand the clock unit lattice and rename TimeControlField.seconds`
   — the VO module + the rename + the brand ripple + test fixture wraps.
2. `fix(clock): guard the NaN clock leak and make the per-player TC hole honest`
   — C-9 + C-10 + the new pins + the audit close notes (C-4, T-6, P-24, C-9,
   C-10; inline `*closed 2026-12-09 (aggregate phase 2)*` notes, phase-1 style;
   the header re-tally stays phase 6).

## Review verdicts

Opus 5.5, 2026-12-09 — **approve-with-fixes**. The brand, the single
`toSeconds` site, the rename, Rust untouched, and the C-9/C-10 guards and
pins all hold; nothing is over-branded. Blocker: the rename changed the
shape of saved data in `game-player{1,2}-settings` (plain `atomWithStorage`,
no migration), so old `{seconds}` data gave `initialTime: undefined`, serde
rejected `initial_time: u64`, and starting a game failed. Fixed with a
read-side migration plus a pin. Nits: `makeMoves` has no `clock` argument;
`TimeInput.setValue` stays `GoMode`; rename the "centiseconds" pin; use
`Milliseconds` instead of `ReturnType<typeof ms>`.

### Plan amendments (implementation report + review)

- Sites the plan missed: `GoModeInput.tsx:53` (`ms(v.c)` at the TimeInput
  boundary) and `BoardGame.tsx:94-95` (the live-clock feed wraps `ms(...)`
  with the null check into Board's branded props).
- `makeMoves` has no `clock` argument — only `makeMove`/`appendMove` (and the
  internal helper) carry the branded argument.
- `TimeInput.setValue` stays `GoMode`; callers wrap `ms(v.c)`.
- `formatTimeControl` converts both fields via `toSeconds`.
- `clock.ts` no longer re-exports `TimeControlField`; the domain module is the
  single import site.
- The audit markdown keeps its existing style (oxfmt's whole-file reformat
  would bury the close notes; the md format gate is not enforced).

### Review fix round (2026-12-09)

Read-side migration in `state/atoms/game.ts` (`migrateOpponentSettings` wraps
the settings storage: a persisted `seconds` becomes `milliseconds`, the same
ms value) + the pin in `persistedAtoms.local.test.ts` + the C-4 audit note.
Nits: the "centiseconds" pin is renamed to "seconds"; `ReturnType<typeof ms>`
becomes `Milliseconds`.

# Plan: phase 6 — verify and re-tally

The closing phase of `.agent/plans/ddd-aggregates-target.md`. No new
invariants: verify the integrated state of phases 1–5 and make the audit
honest about what they changed.

## Tasks

1. **Integration gates** on the final HEAD (all sibling commits + fix rounds
   together): `pnpm test` (full), `pnpm lint`, `pnpm lint:deps`,
   `pnpm exec oxfmt --check` on every file the phases touched,
   `git diff --check`; `cd src-tauri && cargo test && cargo fmt --check`.
2. **Re-tally the audit header** (`reports/invariant-audit.md`):
   - counting rule — an entry moves unenforced → guarded when its invariant
     is enforced at a boundary (type-level or runtime guard); documentary
     closures ("stated", e.g. R-11/R-12/R-14/R-15, C-31/C-33, R-36) get
     their own honest sub-count, not the guarded one; partial closures
     (T-5/T-7 read sides, U-53) move only when both sides closed;
   - tally the inline `*closed 2026-12-09 (aggregate phase N)*` notes and
     the stay-notes; update the 248/226/22 split; add phase 2–5 header
     paragraphs (phase 1's paragraph is the pattern).
3. **Deferred ledger** — every still-open item gets an explicit home: the
   `parser.ts:136` variation attach, S-34's puzzles, U-51's id-collision
   check, S-7/U-52's placeholder pile-up, the `makeMove` in-producer sound
   lift, and the residual CONVENTION/TEST-PINNED entries (the audit's own
   categories carry them).
4. **Notebook** — `.agent/decisions.md` sections for phases 3–5 (written at
   their landings, verified here); `.agent/findings.md` gains the aggregate
   lessons (persisted shapes need a migration + a pin — tsc cannot see
   storage; brands are enumerable by tsc but not by stored data; the
   transaction-body pattern generalises); the gate session's
   `.agent/current-task.md` deferral pointer gets a minimal update.
5. **Explainer** — flip the remaining checklist items (guard placement,
   coverage transaction, GUARDED templates, contracts) with their landing
   refs; re-finalize the page at zero diagnostics.
6. **Target plan** — status lines for phases 3–6; the execution section is
   complete.

## Commits

- `docs(audit): re-tally the invariant audit after the aggregate phases`
- `docs(agent): record the aggregate completion` (notebook)
- the explainer page stays untracked/local.

## Review verdicts

Opus 5.5, 2026-12-10 — **approve-with-fixes** (record only; gates green, no
code changes).

- **Re-tally:** the arithmetic holds, but 4 of the 27 enforced closures broke
  the counting rule. T-5 and C-1 were counted guarded although their notes
  keep the parity readers and the parity-vs-FEN check open. S-31's note says
  "stated". T-3 carries the same `parser.ts:136` remainder that keeps T-7
  partial. P-16 should follow T-23. Corrected split: 46 guarded / 8 stated /
  194 unenforced.
- **Ledger:** gained the parity-vs-FEN check, C-39's unparseable-FEN parity,
  the loaded-from-storage-tree scope, P-24's `elapsedTime` and S-31's
  `migrate`.
- **Notebook:** decisions.md's invented "then approve" for phase 5 is
  corrected; findings' stated count is fixed to 8.
- **Plan verdict sections 1–5:** faithful. Phase 5 gains the correction to
  the turn-derivation verdict.

Status: **executed 2026-12-10** — integration gates green (TS 2327 + 2 xfail,
Rust 308), re-tally committed (`7f3f99cf`), corrections applied in this
review-fix round.

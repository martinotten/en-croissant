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

(Opus 5.5 gets one final pass: the re-tally's honesty, the deferred ledger's
completeness, and the integrated gate output.)

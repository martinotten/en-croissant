/**
 * The frontend representation of the Rust `GameStatus` machine
 * (`src-tauri/src/game/types.rs`): one per-tab lifecycle, four production
 * transitions, all through this pure table.
 *
 * How the events relate to the boundary:
 * - `gameStarted` rides the start command's response; the start use case has
 *   already written the game id via its `onStarting` callback before this
 *   transition fires.
 * - `gameOver` is delivered by the live-game subscription: a `GameOverEvent`
 *   (checkmate, timeout, resignation, abandonment) or a finished startup
 *   snapshot. The caller stores the mapped `GameOutcome` in the tree.
 * - `aborted` never arrives from the backend — `abort_game` removes the game
 *   from its registry instead of publishing a finish — so the UI records the
 *   abort locally with result `"*"`.
 * - `newGame` is a UI action: the caller clears the game id, clocks and tree
 *   alongside this transition.
 *
 * Each event only fires from the phase its UI path renders (the start panel
 * in `settingUp`, abort/resign while `playing`, New Game while `gameOver`),
 * so the unreachable cells are no-ops rather than silent corrections.
 *
 * The guards describe the phase each writer's UI path renders; they are not
 * an async identity check. `currentGameStateAtom` is tab-scoped, so a write
 * that resolves after a tab switch lands on the newly selected tab (existing
 * targeting behaviour, pinned by the deferred start/abort tests).
 */
export type GamePhase = "settingUp" | "playing" | "gameOver";

export type GamePhaseEvent =
    | { type: "gameStarted" }
    | { type: "gameOver" }
    | { type: "aborted" }
    | { type: "newGame" };

export const INITIAL_GAME_PHASE: GamePhase = "settingUp";

export function nextGamePhase(phase: GamePhase, event: GamePhaseEvent): GamePhase {
    switch (event.type) {
        case "gameStarted":
            return phase === "settingUp" ? "playing" : phase;
        case "gameOver":
        case "aborted":
            return phase === "playing" ? "gameOver" : phase;
        case "newGame":
            return phase === "gameOver" ? "settingUp" : phase;
    }
}

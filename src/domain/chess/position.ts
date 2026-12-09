import { Chess, type Color, type PositionError } from "chessops";
import { type FenError, parseFen } from "chessops/fen";

export type ChessopsError = FenError | PositionError;

export function positionFromFen(fen: string): [Chess, null] | [null, ChessopsError] {
    const [setup, error] = parseFen(fen).unwrap(
        (value) => [value, null],
        (cause) => [null, cause],
    );
    if (error) return [null, error];

    return Chess.fromSetup(setup).unwrap(
        (position) => [position, null],
        (cause) => [null, cause],
    );
}

/**
 * The one FEN→turn derivation: every reader that answers "who is to move?"
 * from a FEN goes through here (audit C-1/T-5 — the clock and the eval
 * chart used to derive it independently, and nothing checked they agreed).
 * `null` for an unparseable or invalid-setup FEN (C-39).
 */
export function sideToMoveFromFen(fen: string): Color | null {
    const [position] = positionFromFen(fen);
    return position?.turn ?? null;
}

export function stripClock(fen: string): string {
    return fen.split(" ").slice(0, -2).join(" ");
}

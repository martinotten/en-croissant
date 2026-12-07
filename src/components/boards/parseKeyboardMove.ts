import { parseSanOrUci } from "@/domain/chess/san";
import { positionFromFen } from "@/domain/chess/position";

export function parseKeyboardMove(san: string, fen: string) {
    function cleanSan(san: string) {
        // Normalize castling: O, o, or 0 with optional hyphens
        if (/^[oO0]-?[oO0]-?[oO0]$/.test(san)) return "O-O-O";
        if (/^[oO0]-?[oO0]$/.test(san)) return "O-O";
        // Uppercase piece letters for non-castling moves
        return san.replace(/^([kqbnr])/i, (_, match) => match.toUpperCase());
    }

    const [pos] = positionFromFen(fen);
    if (!pos) {
        return null;
    }
    const move = parseSanOrUci(pos, san);
    if (move) {
        return move;
    }
    const newSan = cleanSan(san);
    const newMove = parseSanOrUci(pos, newSan);
    if (newMove) {
        return newMove;
    }
    return null;
}

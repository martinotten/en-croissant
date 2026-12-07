import { type Chess, type Move, parseUci } from "chessops";
import { parseSan } from "chessops/san";

export function parseSanOrUci(pos: Chess, sanOrUci: string): Move | null {
    const sanParsed = parseSan(pos, sanOrUci);
    if (sanParsed) {
        return sanParsed;
    }

    const uciParsed = parseUci(sanOrUci);
    if (uciParsed) {
        return uciParsed;
    }

    return null;
}

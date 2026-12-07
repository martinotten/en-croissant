import { makeSquare, type Move, roleToChar } from "chessops";

export function makeLan(node: { move: Move | null; san: string | null }): string {
    const { move, san } = node;
    if (!move || !san) return san ?? "";
    if (san.startsWith("O-O")) return san; // castling notation is the same in LAN

    if (!("from" in move)) return san; // drops (variants) — fall back

    const from = makeSquare(move.from);
    const to = makeSquare(move.to);
    const isCapture = san.includes("x");
    const pieceLetter = san.match(/^[NBRQK]/)?.[0] ?? "";
    const promotion = move.promotion ? `=${roleToChar(move.promotion).toUpperCase()}` : "";
    const suffix = san.endsWith("#") ? "#" : san.endsWith("+") ? "+" : "";

    return `${pieceLetter}${from}${isCapture ? "x" : "-"}${to}${promotion}${suffix}`;
}

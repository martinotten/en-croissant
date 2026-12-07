import { type Chess, makeSquare, parseSquare, type Square, type SquareName } from "chessops";
import type { TreeNode } from "@/domain/tree/node";

// The square a move lands on, as shown on the board. chessops records castling
// as the king moving onto its rook, so castling (with or without a check or
// mate suffix) is mapped to the king's destination instead.
export function getMoveDestination(
    node: Pick<TreeNode, "san" | "halfMoves" | "move">,
): Square | undefined {
    const san = node.san?.replace(/[+#]+$/, "");
    if (san === "O-O") return parseSquare(node.halfMoves % 2 === 1 ? "g1" : "g8");
    if (san === "O-O-O") return parseSquare(node.halfMoves % 2 === 1 ? "c1" : "c8");
    return node.move?.to;
}

export function forceEnPassant(dests: Map<SquareName, SquareName[]>, pos: Chess) {
    const epSquare = pos.epSquare ? makeSquare(pos.epSquare) : undefined;
    if (!epSquare) {
        return dests;
    }
    for (const [from, to] of dests.entries()) {
        let seen = false;
        if (to.includes(epSquare)) {
            seen = true;
            dests.set(from, [epSquare]);
        }
        if (!seen) {
            dests.delete(from);
        }
    }
    return dests;
}

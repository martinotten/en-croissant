import { type Move, makeUci } from "chessops";
import { type Chess, normalizeMove } from "chessops/chess";
import { positionFromFen } from "@/domain/chess/position";
import type { TreeNode } from "@/domain/tree/node";

export function getLastMainlinePosition(root: TreeNode): number[] {
    const position = [];
    for (let node = root; node.children.length > 0; node = node.children[0]) {
        if (node.move) {
            position.push(0);
        }
    }
    return position;
}

export function getMainLine(root: TreeNode): string[] {
    return getVariationLine(root, getLastMainlinePosition(root), true);
}

export function uciNormalize(chess: Chess, move: Move) {
    const frcMove = normalizeMove(chess, move);
    return makeUci(frcMove);
}

export function getVariationLine(
    root: TreeNode,
    position: number[],
    includeLastMove = false,
): string[] {
    const moves = [];
    let node = root;
    const [chess] = positionFromFen(root.fen);
    if (!chess) {
        return [];
    }
    for (const pos of position) {
        const child = node.children[pos];
        if (!child) break;
        node = child;
        if (node.move) {
            moves.push(uciNormalize(chess, node.move));
            chess.play(node.move);
        }
    }
    if (includeLastMove && node.children.length > 0) {
        moves.push(uciNormalize(chess, node.children[0].move!));
    }
    return moves;
}

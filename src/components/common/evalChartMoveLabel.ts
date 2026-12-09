import { sideToMoveFromFen } from "@/domain/chess/position";
import type { TreeNode } from "@/domain/tree/node";

/**
 * The eval chart's x-axis label for a move: `1. e4` when White played it
 * (the node's FEN has Black to move) and `1... e5` when Black did. The side
 * to move comes from the shared FEN→turn derivation — the same answer
 * `getClockInfo` gives for the same node (audit C-1/T-5: the two readers
 * may not disagree). An unparseable FEN labels like a Black move, as the
 * inline `pos?.turn === "black"` check it replaces did.
 */
export function moveLabel(node: TreeNode): string {
    const turn = sideToMoveFromFen(node.fen);
    return `${Math.ceil(node.halfMoves / 2)}.${turn === "black" ? "" : ".."} ${node.san}${node.annotations}`;
}

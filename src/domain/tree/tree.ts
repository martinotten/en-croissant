import type { Chess, Move, Setup } from "chessops";
import { INITIAL_FEN, makeFen } from "chessops/fen";
import { makeSan } from "chessops/san";
import { positionFromFen } from "@/domain/chess/position";
import { toSeconds, type Milliseconds } from "@/domain/time/timeControl";
import type { TreeNode, TreeState } from "./node";

/** Root `halfMoves` agrees with the FEN's fullmove number (audit T-23). */
export function rootHalfMovesFromSetup(setup: Pick<Setup, "fullmoves" | "turn">): number {
    return (setup.fullmoves - 1) * 2 + (setup.turn === "black" ? 1 : 0);
}

export function defaultTree(fen?: string): TreeState {
    const [position] = positionFromFen(fen ?? INITIAL_FEN);

    return {
        dirty: false,
        position: [],
        root: {
            fen: fen?.trim() ?? INITIAL_FEN,
            move: null,
            san: null,
            children: [],
            score: null,
            depth: null,
            halfMoves: position ? rootHalfMovesFromSetup(position.toSetup()) : 0,
            shapes: [],
            annotations: [],
            comment: "",
        },
        headers: {
            id: 0,
            fen: fen ?? INITIAL_FEN,
            black: "",
            white: "",
            result: "*",
            event: "",
            site: "",
        },
        report: { inProgress: false },
    };
}

export function createNode({
    fen,
    move,
    san,
    halfMoves,
    clock,
}: {
    move: Move;
    san: string;
    fen: string;
    halfMoves: number;
    clock?: Milliseconds;
}): TreeNode {
    return {
        fen,
        move,
        san,
        children: [],
        score: null,
        depth: null,
        halfMoves,
        shapes: [],
        annotations: [],
        comment: "",
        clock: clock !== undefined ? toSeconds(clock) : undefined,
    };
}

export type ChildNodeResult = { node: TreeNode; created: boolean; position: Chess };

/**
 * The tree aggregate's node-creation boundary (audit phase 1): the only guarded
 * place where children are inserted. Checks first, one commit last — the only
 * tree mutation is the final unshift/push.
 *
 * - unparseable parent fen or illegal move → `null` (no mutation; T-22: the
 *   `"--"` empty-origin case is subsumed by `isLegal`)
 * - fen and halfMoves are derived from the parent (T-4/T-5); the ms→s clock
 *   conversion stays at the node boundary, via `toSeconds` (T-6); move and
 *   san are always set together (T-18)
 * - a sibling with the same SAN is returned instead of duplicated (T-3): with
 *   legality gated first, SAN is unique among legal standard-chess siblings,
 *   while geometry is not — castling arrives as both `e1g1` (UCI, board drags)
 *   and `e1h1` (`parseSan`), and both render as `O-O`
 * - `mainline` inserts at index 0, the mainline position (T-7)
 */
export function createChildNode(
    parent: TreeNode,
    move: Move,
    options?: { mainline?: boolean; clock?: Milliseconds },
): ChildNodeResult | null {
    const [pos] = positionFromFen(parent.fen);
    if (!pos) return null;
    if (!pos.isLegal(move)) return null;

    const san = makeSan(pos, move);
    pos.play(move);
    const fen = makeFen(pos.toSetup());

    const existing = parent.children.find((child) => child.san === san);
    if (existing) return { node: existing, created: false, position: pos };

    const node = createNode({
        fen,
        move,
        san,
        halfMoves: parent.halfMoves + 1,
        clock: options?.clock,
    });
    if (options?.mainline) {
        parent.children.unshift(node);
    } else {
        parent.children.push(node);
    }
    return { node, created: true, position: pos };
}

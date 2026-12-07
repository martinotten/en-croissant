import { parseUci } from "chessops";
import { INITIAL_FEN } from "chessops/fen";
import { expect, test } from "vitest";
import { parsePgnTokens } from "@/domain/pgn/parser";
import { positionFromFen } from "@/domain/chess/position";
import { defaultTree } from "@/domain/tree/tree";
import type { Annotation } from "@/domain/annotation/annotation";
import type { TreeNode } from "@/domain/tree/node";
import { getLastMainlinePosition, getMainLine, getVariationLine, uciNormalize } from "../line";

const san = (value: string) => ({ type: "San" as const, value });

function tree(...moves: string[]) {
    return parsePgnTokens(moves.map(san));
}

function treeNode(partial: {
    fen: string;
    halfMoves: number;
    move?: TreeNode["move"];
    san?: string | null;
    children?: TreeNode[];
}): TreeNode {
    return {
        fen: partial.fen,
        move: partial.move ?? null,
        san: partial.san ?? null,
        children: partial.children ?? [],
        score: null,
        depth: null,
        halfMoves: partial.halfMoves,
        shapes: [],
        annotations: [],
        comment: "",
    };
}

function moveNode(annotations: Annotation[] = []): TreeNode {
    return {
        fen: "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1",
        move: { from: 12, to: 28 },
        san: "e4",
        children: [],
        score: null,
        depth: null,
        halfMoves: 1,
        shapes: [],
        annotations,
        comment: "",
    };
}

test("getLastMainlinePosition follows the first child of the main line", () => {
    expect(getLastMainlinePosition(tree().root)).toEqual([]);
    expect(getLastMainlinePosition(tree("e4").root)).toEqual([]);
    expect(getLastMainlinePosition(tree("e4", "e5", "Nf3").root)).toEqual([0, 0]);
});

test("getMainLine returns the whole main line in uci", () => {
    expect(getMainLine(tree().root)).toEqual([]);
    expect(getMainLine(tree("e4").root)).toEqual(["e2e4"]);
    expect(getMainLine(tree("e4", "e5", "Nf3").root)).toEqual(["e2e4", "e7e5", "g1f3"]);
});

test("getMainLine tolerates a tree without a position", () => {
    const broken = tree("e4");
    broken.root.fen = "not a fen";

    expect(getMainLine(broken.root)).toEqual([]);
});

test("getVariationLine resolves a variation path", () => {
    const parsed = parsePgnTokens([
        san("e4"),
        { type: "ParenOpen" },
        san("d4"),
        san("d5"),
        { type: "ParenClose" },
    ]);

    expect(getVariationLine(parsed.root, [1])).toEqual(["d2d4"]);
    expect(getVariationLine(parsed.root, [1], true)).toEqual(["d2d4", "d7d5"]);
    expect(getVariationLine(parsed.root, [5])).toEqual([]);
});

test("uciNormalize keeps ordinary moves untouched", () => {
    const [position] = positionFromFen(INITIAL_FEN);
    const move = parseUci("e2e4")!;

    expect(uciNormalize(position!, move)).toBe("e2e4");
});

test("variation line stops at the last existing move", () => {
    const root = defaultTree().root;
    root.children = [moveNode()];

    expect(() => getVariationLine(root, [0, 3])).not.toThrow();
    expect(getVariationLine(root, [0, 3])).toEqual(["e2e4"]);
});

test("getVariationLine skips a child without a move", () => {
    const ghost = treeNode({ fen: "ghost", halfMoves: 1 });
    const root = treeNode({ fen: INITIAL_FEN, halfMoves: 0, children: [ghost] });

    expect(getVariationLine(root, [0])).toEqual([]);
});

test("getMainLine normalises castling against the played-from position", () => {
    const castle = treeNode({
        fen: "after-castle",
        halfMoves: 2,
        move: { from: 60, to: 62 },
        san: "O-O",
    });
    const e4 = treeNode({
        fen: "after-e4",
        halfMoves: 1,
        move: { from: 12, to: 28 },
        san: "e4",
        children: [castle],
    });
    const root = treeNode({ fen: INITIAL_FEN, halfMoves: 0, children: [e4] });

    // Without replaying e4 first, the castling rook would be normalised
    // against white's h1 rook instead of black's h8.
    expect(getMainLine(root)).toEqual(["e2e4", "e8h8"]);
});

import { parseUci } from "chessops";
import { INITIAL_FEN, makeFen } from "chessops/fen";
import { parseSan } from "chessops/san";
import { describe, expect, it } from "vitest";
import { positionFromFen } from "@/domain/chess/position";
import { ms } from "@/domain/time/timeControl";
import { createChildNode, defaultTree, rootHalfMovesFromSetup } from "../tree";

const e2e4 = parseUci("e2e4")!;
const d2d4 = parseUci("d2d4")!;
const nf3 = parseUci("g1f3")!;
const CASTLING_FEN = "r3k2r/pppppppp/8/8/8/8/PPPPPPPP/R3K2R w KQkq - 0 1";

describe("createChildNode", () => {
    it("rejects an illegal move without touching the parent", () => {
        const tree = defaultTree();
        const result = createChildNode(tree.root, parseUci("e2e5")!);

        expect(result).toBeNull();
        expect(tree.root.children).toEqual([]);
    });

    it("rejects a move on an unparseable parent fen", () => {
        const tree = defaultTree();
        tree.root.fen = "garbage";

        expect(createChildNode(tree.root, e2e4)).toBeNull();
    });

    it("derives fen and halfMoves from the parent", () => {
        const tree = defaultTree();
        const result = createChildNode(tree.root, e2e4);

        const [expected] = positionFromFen(INITIAL_FEN);
        expected!.play(e2e4);

        expect(result?.created).toBe(true);
        expect(result?.node.halfMoves).toBe(1);
        expect(result?.node.fen).toBe(makeFen(expected!.toSetup()));
        expect(tree.root.children).toEqual([result?.node]);
    });

    it("always sets move and san together", () => {
        const result = createChildNode(defaultTree().root, e2e4);

        expect(result?.node.move).not.toBeNull();
        expect(result?.node.san).toBe("e4");
    });

    it("returns the existing child for a duplicate move", () => {
        const tree = defaultTree();
        const first = createChildNode(tree.root, e2e4)!;
        const second = createChildNode(tree.root, e2e4)!;

        expect(second.created).toBe(false);
        expect(second.node).toBe(first.node);
        expect(tree.root.children).toHaveLength(1);
    });

    it("dedups castling shapes that render the same SAN", () => {
        const tree = defaultTree(CASTLING_FEN);
        const [pos] = positionFromFen(CASTLING_FEN);
        const kingToRook = parseSan(pos!, "O-O")!; // e1h1 shape, from the parser
        const kingToTarget = parseUci("e1g1")!; // e1g1 shape, from UCI and board drags
        expect(kingToRook.to).not.toBe(kingToTarget.to);

        const first = createChildNode(tree.root, kingToRook)!;
        expect(first.node.san).toBe("O-O");
        const second = createChildNode(tree.root, kingToTarget)!;

        expect(second.created).toBe(false);
        expect(second.node).toBe(first.node);
        expect(tree.root.children).toHaveLength(1);
    });

    it("unshifts the mainline move and pushes variations", () => {
        const tree = defaultTree();
        createChildNode(tree.root, e2e4);
        createChildNode(tree.root, d2d4);
        const mainline = createChildNode(tree.root, nf3, { mainline: true })!;

        expect(mainline.created).toBe(true);
        expect(tree.root.children.map((child) => child.san)).toEqual(["Nf3", "e4", "d4"]);
    });

    it("converts the clock from milliseconds to seconds", () => {
        const result = createChildNode(defaultTree().root, e2e4, { clock: ms(180000) })!;

        expect(result.node.clock).toBe(180);
    });
});

describe("rootHalfMovesFromSetup", () => {
    it("agrees with the FEN's fullmove number", () => {
        expect(rootHalfMovesFromSetup({ fullmoves: 1, turn: "white" })).toBe(0);
        expect(rootHalfMovesFromSetup({ fullmoves: 3, turn: "white" })).toBe(4);
        expect(rootHalfMovesFromSetup({ fullmoves: 3, turn: "black" })).toBe(5);
    });
});

describe("defaultTree", () => {
    it("derives the root halfMoves from the fen's fullmove number", () => {
        const white = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 3";
        const black = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 3";

        expect(defaultTree(white).root.halfMoves).toBe(4);
        expect(defaultTree(black).root.halfMoves).toBe(5);
        expect(defaultTree().root.halfMoves).toBe(0);
    });

    it("falls back to 0 for an unparseable fen", () => {
        expect(defaultTree("garbage").root.halfMoves).toBe(0);
    });
});

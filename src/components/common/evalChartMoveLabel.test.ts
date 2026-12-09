import { parseUci } from "chessops";
import { expect, test } from "vitest";
import { moveLabel } from "./evalChartMoveLabel";
import { getClockInfo } from "@/utils/clock";
import { createNode, defaultTree } from "@/domain/tree/tree";
import { ms } from "@/domain/time/timeControl";

// The C-1 hazard: the clock and the eval chart both answer "whose move?"
// from a FEN, and nothing checked the two agreed. Both now read the shared
// domain derivation — this pins them to the same answer on one fixture.
test("the eval chart and the clock derive the same side to move", () => {
    // shared fixture: 1.e4 (Black to move after) and 1...e5 (White to move after)
    const tree = defaultTree();
    const e4 = createNode({
        fen: "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1",
        move: parseUci("e2e4")!,
        san: "e4",
        halfMoves: 1,
        clock: ms(598_200),
    });
    const e5 = createNode({
        fen: "rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2",
        move: parseUci("e7e5")!,
        san: "e5",
        halfMoves: 2,
        clock: ms(598_500),
    });
    tree.root.children.push(e4);
    e4.children.push(e5);

    // EvalChart: the FEN's turn decides whose move a node is
    expect(moveLabel(e4)).toBe("1. e4");
    expect(moveLabel(e5)).toBe("1... e5");

    // getClockInfo: at e5 — White to move per the same derivation — the
    // running White clock is the parent's annotation and Black's is the
    // current one
    const clocks = getClockInfo({
        headers: tree.headers,
        root: tree.root,
        currentClock: e5.clock,
        fen: e5.fen,
        position: [0, 0],
    });
    expect(clocks.white.value).toBe(e4.clock);
    expect(clocks.black.value).toBe(e5.clock);
});

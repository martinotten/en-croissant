import { parseUci } from "chessops";
import { INITIAL_FEN } from "chessops/fen";
import { beforeEach, expect, test } from "vitest";
import type { AnalysisMove } from "@/domain/tree/types";
import { createTreeStore } from "@/state/store/tree";
import { defaultTree } from "@/utils/treeReducer";

const store = createTreeStore();

beforeEach(() => {
    store.setState(defaultTree());
});

function entry(uci: string, cp: number): AnalysisMove {
    return {
        depth: 1,
        multipv: 1,
        nodes: 1,
        score: { value: { type: "cp", value: cp }, wdl: null },
        nps: 1000,
        sanMoves: [],
        uciMoves: [uci],
    };
}

function step(uci: string, cp: number) {
    return { best: [entry(uci, cp)], novelty: false, is_sacrifice: false };
}

test("setAnnotation toggles an existing annotation off", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().setAnnotation("!");

    store.getState().setAnnotation("!");

    expect(store.getState().currentNode().annotations).toEqual([]);
});

test("setAnnotation replaces an annotation of the same group", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().setAnnotation("!");

    store.getState().setAnnotation("?");

    expect(store.getState().currentNode().annotations).toEqual(["?"]);
});

test("setHeaders rebuilds the tree when the headers carry a new fen", () => {
    store.setState({ ...defaultTree("4k3/8/8/8/8/8/8/4K3 w - - 0 1"), position: [0] });

    store.getState().setHeaders({ ...defaultTree().headers, fen: INITIAL_FEN });

    expect(store.getState().position).toEqual([]);
    expect(store.getState().root.fen).toBe(INITIAL_FEN);
    expect(store.getState().root.children).toEqual([]);
});

test("makeMove returns to an existing child of the current node", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();

    store.getState().makeMove({ payload: parseUci("e2e4")! });

    expect(store.getState().root.children).toHaveLength(1);
    expect(store.getState().position).toEqual([0]);
});

test("makeMove keeps the position when it may not change", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();

    store.getState().makeMove({ payload: parseUci("e2e4")!, changePosition: false });

    expect(store.getState().position).toEqual([]);
});

test("promoteVariation leaves a main line path alone", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    const before = structuredClone(store.getState().root);

    store.getState().promoteVariation([0]);

    expect(store.getState().root).toEqual(before);
    expect(store.getState().position).toEqual([0]);
});

test("setShapes clears the shapes of the current node", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().setShapes([{ orig: "e2", brush: "green" }]);

    store.getState().setShapes([]);

    expect(store.getState().currentNode().shapes).toEqual([]);
});

test("goToBranchStart walks back to the start of the branch", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().makeMove({ payload: parseUci("e7e5")! });
    store.getState().goToStart();
    store.getState().makeMove({ payload: parseUci("d2d4")! });

    store.getState().goToBranchStart();

    expect(store.getState().position).toEqual([]);
});

test("goToNext does nothing at the end of a line", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });

    store.getState().goToNext();
    store.getState().goToNext();

    expect(store.getState().position).toEqual([0]);
});

test("addAnalysis keeps variations hidden when asked to", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();

    store.getState().addAnalysis([step("d2d4", 500), step("e2e4", -500)], {
        showVariations: false,
    });

    expect(store.getState().root.children.map((c) => c.san)).toEqual(["e4"]);
    // the step is written onto the nodes it analyses, not just the variation
    expect(store.getState().root.score!.value).toEqual({ type: "cp", value: 500 });
    expect(store.getState().root.annotations).toContain("??");
    expect(store.getState().root.children[0].score!.value).toEqual({ type: "cp", value: -500 });
});

test("addAnalysis skips the variation for a node that is not a mistake", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();

    store.getState().addAnalysis([step("e2e4", 10), step("e2e4", 20)], { showVariations: true });

    expect(store.getState().root.children.map((c) => c.san)).toEqual(["e4"]);
    expect(store.getState().root.score!.value).toEqual({ type: "cp", value: 10 });
    expect(store.getState().root.children[0].score!.value).toEqual({ type: "cp", value: 20 });
});

test("addAnalysis stops the variation at an unparsable engine move", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();
    const first = entry("d2d4", 500);
    first.uciMoves = ["d2d4", "not-a-move"];

    store
        .getState()
        .addAnalysis([{ best: [first], novelty: false, is_sacrifice: false }, step("e2e4", -500)], {
            showVariations: true,
        });

    expect(store.getState().root.children.map((c) => c.san)).toEqual(["e4", "d4"]);
    expect(store.getState().root.children[1].children).toEqual([]);
    expect(store.getState().root.score!.value).toEqual({ type: "cp", value: 500 });
    expect(store.getState().root.children[0].score!.value).toEqual({ type: "cp", value: -500 });
    expect(store.getState().root.annotations).toContain("??");
});

test("addAnalysis reuses an existing variation for the same best move", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();
    store.getState().makeMove({ payload: parseUci("d2d4")!, changePosition: false });
    store.getState().goToStart();

    store.getState().addAnalysis(
        [
            {
                best: [{ ...entry("d2d4", 500), uciMoves: ["d2d4", "d7d5"] }],
                novelty: false,
                is_sacrifice: false,
            },
            step("e2e4", -500),
        ],
        { showVariations: true },
    );

    // no duplicate d4 child: reuse returns the existing variation untouched
    expect(store.getState().root.children.map((c) => c.san)).toEqual(["e4", "d4"]);
    const variation = store.getState().root.children[1];
    expect(variation.san).toBe("d4");
    expect(variation.children).toEqual([]);
});

test("goToNext steps forward along an existing line", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().makeMove({ payload: parseUci("e7e5")! });
    store.getState().goToMove([0]);

    store.getState().goToNext();

    expect(store.getState().position).toEqual([0, 0]);
});

test("makeMove ignores text for a node whose fen cannot be parsed", () => {
    store.setState({ ...defaultTree(), root: { ...defaultTree().root, fen: "garbage" } });

    store.getState().makeMove({ payload: "e4" });

    expect(store.getState().position).toEqual([]);
});

test("makeMove ignores a move for a node whose fen cannot be parsed", () => {
    store.setState({ ...defaultTree(), root: { ...defaultTree().root, fen: "garbage" } });

    store.getState().makeMove({ payload: parseUci("e2e4")! });

    expect(store.getState().position).toEqual([]);
});

test("deleteMove removes a variation by its explicit path", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();
    store.getState().makeMove({ payload: parseUci("d2d4")!, changePosition: false });

    store.getState().deleteMove([1]);

    expect(store.getState().root.children.map((child) => child.san)).toEqual(["e4"]);
});

test("deleteMove keeps the tree intact for a path that does not resolve to a child", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    const before = structuredClone(store.getState().root);

    // The empty path and a path past the last move both resolve the parent to the
    // node itself, which used to splice(-1, 1) the last mainline child away.
    store.getState().deleteMove([]);
    store.getState().deleteMove([5]);

    expect(store.getState().root).toEqual(before);
    expect(store.getState().position).toEqual([0]);
});

// getNodeAtPath falls back to the closest existing node, so an out-of-range path
// resolves to the root rather than to nothing.
test("setScore records on the closest existing node when the path is out of range", () => {
    store.setState({ ...defaultTree(), position: [9] });

    store.getState().setScore({
        value: { type: "cp", value: 20 },
        wdl: null,
    });

    expect(store.getState().root.score).toEqual({
        value: { type: "cp", value: 20 },
        wdl: null,
    });
});

test("setAnnotation keeps annotations of different groups and sorts them by nag", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });

    store.getState().setAnnotation("N");
    store.getState().setAnnotation("!");

    expect(store.getState().currentNode().annotations).toEqual(["!", "N"]);

    store.getState().setAnnotation("??");
    store.getState().setAnnotation("!?");

    expect(store.getState().currentNode().annotations).toEqual(["!?", "N"]);
});

test("addAnalysis leaves out a variation whose best move cannot be parsed", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();
    const broken = entry("zzz", 500);
    broken.uciMoves = ["zzz"];

    store
        .getState()
        .addAnalysis(
            [
                { best: [broken], novelty: false, is_sacrifice: false },
                step("d2d4", 500),
                step("e2e4", -500),
            ],
            { showVariations: true },
        );

    expect(store.getState().root.children.map((child) => child.san)).toEqual(["e4"]);
});

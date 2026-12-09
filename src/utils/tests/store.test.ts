import { Chess, parseUci } from "chessops";
import { INITIAL_FEN, makeFen } from "chessops/fen";
import { parseSan } from "chessops/san";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { type PgnToken } from "@/domain/pgn/types";
import { innerParsePgn } from "@/domain/pgn/parser";
import { createTreeStore } from "@/state/store/tree";
import type { TreeState } from "@/domain/tree/node";
import { ms } from "@/domain/time/timeControl";
import { createChildNode, createNode, defaultTree } from "@/domain/tree/tree";

const store = createTreeStore();

beforeEach(() => {
    store.setState(defaultTree());
});

const e4 = parseUci("e2e4")!;
const d5 = parseUci("d7d5")!;
const treeE4D5: () => TreeState = () => ({
    ...defaultTree(),
    position: [0, 0],
    root: {
        fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1",
        move: null,
        san: null,
        children: [
            {
                fen: "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1",
                move: e4,
                san: "e4",
                children: [
                    {
                        fen: "rnbqkbnr/ppp1pppp/8/3p4/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2",
                        move: d5,
                        san: "d5",
                        clock: undefined,
                        children: [],
                        score: null,
                        depth: null,
                        halfMoves: 2,
                        shapes: [],
                        annotations: [],
                        comment: "",
                    },
                ],
                clock: undefined,
                score: null,
                depth: null,
                halfMoves: 1,
                shapes: [],
                annotations: [],
                comment: "",
            },
        ],
        score: null,
        depth: null,
        halfMoves: 0,
        shapes: [],
        annotations: [],
        comment: "",
    },
    report: {
        inProgress: false,
    },
});

const treeE4D5Nf3: () => TreeState = () => ({
    ...defaultTree(),
    position: [0, 0],
    root: {
        fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1",
        move: null,
        san: null,
        children: [
            {
                fen: "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1",
                move: e4,
                san: "e4",
                children: [
                    {
                        fen: "rnbqkbnr/ppp1pppp/8/3p4/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2",
                        move: d5,
                        san: "d5",
                        clock: undefined,
                        children: [],
                        score: null,
                        depth: null,
                        halfMoves: 2,
                        shapes: [],
                        annotations: [],
                        comment: "",
                    },
                ],
                clock: undefined,
                score: null,
                depth: null,
                halfMoves: 1,
                shapes: [],
                annotations: [],
                comment: "",
            },
            {
                fen: "rnbqkbnr/pppppppp/8/8/8/5N2/PPPPPPPP/RNBQKB1R b KQkq - 1 1",
                move: parseUci("g1f3")!,
                san: "Nf3",
                children: [],
                clock: undefined,
                score: null,
                depth: null,
                halfMoves: 1,
                shapes: [],
                annotations: [],
                comment: "",
            },
        ],
        score: null,
        depth: null,
        halfMoves: 0,
        shapes: [],
        annotations: [],
        comment: "",
    },
    report: {
        inProgress: false,
    },
});

const getNewState = () => {
    const s = store.getState();
    return {
        root: s.root,
        position: s.position,
        headers: s.headers,
        dirty: s.dirty,
        report: {
            inProgress: false,
        },
    };
};

test("should handle save", () => {
    store.setState({ dirty: true });
    store.getState().save();

    expect(getNewState()).toStrictEqual({ ...defaultTree(), dirty: false });
});

test("should handle setState", () => {
    store.getState().setState(treeE4D5());
    expect(getNewState()).toStrictEqual(treeE4D5());
});

test("should handle reset", () => {
    store.setState(treeE4D5());
    store.getState().reset();
    expect(getNewState()).toStrictEqual(defaultTree());
});

test("should handle setHeaders", () => {
    store.getState().setHeaders({
        ...defaultTree().headers,
        orientation: "black",
        start: [1],
    });

    expect(getNewState()).toStrictEqual({
        ...defaultTree(),
        dirty: true,
        headers: {
            ...defaultTree().headers,
            orientation: "black",
            start: [1],
        },
    });
});

test("should handle setStart", () => {
    store.getState().setStart([1]);

    expect(getNewState()).toStrictEqual({
        ...defaultTree(),
        dirty: true,
        headers: { ...defaultTree().headers, start: [1] },
    });
});

test("should handle makeMove", () => {
    store.getState().makeMove({ payload: e4 });

    expect(getNewState()).toStrictEqual({
        ...defaultTree(),
        dirty: true,
        position: [0],
        root: {
            ...defaultTree().root,
            children: [
                {
                    fen: "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1",
                    move: e4,
                    san: "e4",
                    children: [],
                    score: null,
                    clock: undefined,
                    depth: null,
                    halfMoves: 1,
                    shapes: [],
                    annotations: [],
                    comment: "",
                },
            ],
        },
    });
});

test("should handle makeMoves", () => {
    store.getState().makeMoves({ payload: ["e4", "d5"] });

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        dirty: true,
        position: [0, 0],
    });
});

test("should handle goToStart", () => {
    store.setState(treeE4D5());
    store.getState().goToStart();

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        position: [],
    });
});

test("should handle goToEnd", () => {
    store.setState({ ...treeE4D5(), position: [] });
    store.getState().goToEnd();

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        position: [0, 0],
    });
});

test("should handle goToNext", () => {
    store.setState({ ...treeE4D5(), position: [] });
    store.getState().goToNext();

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        position: [0],
    });
});

test("should handle goToPrevious", () => {
    store.setState({ ...treeE4D5(), position: [0] });
    store.getState().goToPrevious();

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        position: [],
    });
});

test("should handle goToBranchEnd", () => {
    store.setState({ ...treeE4D5(), position: [] });
    store.getState().goToBranchEnd();

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        position: [0, 0],
    });
});

test("should handle goToBranchStart", () => {
    store.setState({ ...treeE4D5(), position: [0, 0] });
    store.getState().goToBranchStart();

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        position: [],
    });
});

test("should handle goToMove", () => {
    store.setState({ ...treeE4D5(), position: [] });
    store.getState().goToMove([0]);

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        position: [0],
    });
});

test("should handle deleteMove", () => {
    store.setState(treeE4D5());
    store.getState().deleteMove([0]);

    expect(getNewState()).toStrictEqual({ ...defaultTree(), dirty: true });
});

function variationFixture() {
    const tree = defaultTree();
    tree.root.children = ["e4", "d4", "c4"].map((san, index) => {
        const pos = Chess.default();
        const move = parseSan(pos, san)!;
        pos.play(move);
        const node = createNode({ fen: makeFen(pos.toSetup()), move, san, halfMoves: 1 });
        if (index > 0) {
            const reply = parseSan(pos, "e5")!;
            pos.play(reply);
            node.children.push(
                createNode({ fen: makeFen(pos.toSetup()), move: reply, san: "e5", halfMoves: 2 }),
            );
        }
        return node;
    });
    return tree;
}

test.each([
    [1, 2, 1],
    [2, 0, 1],
    [2, 1, 1],
] as const)("selected branch %i survives deleting sibling %i", (selected, deleted, expected) => {
    const tree = variationFixture();
    tree.position = [selected, 0];
    tree.headers.start = [selected, 0];
    const selectedFen = tree.root.children[selected].children[0].fen;
    store.setState(tree);
    store.getState().deleteMove([deleted]);
    expect(store.getState().position).toEqual([expected, 0]);
    expect(store.getState().currentNode()?.fen).toBe(selectedFen);
    expect(store.getState().headers.start).toEqual([expected, 0]);
});

test("deleting the selected variation returns to its parent and clears its start path", () => {
    const tree = variationFixture();
    tree.position = [1, 0];
    tree.headers.start = [1, 0];
    store.setState(tree);
    store.getState().deleteMove([1]);
    expect(store.getState().position).toEqual([]);
    expect(store.getState().currentNode().fen).toBe(tree.root.fen);
    expect(store.getState().headers.start).toBeUndefined();
});

test("deleting a later branch leaves an earlier selection and start unchanged", () => {
    const tree = variationFixture();
    tree.position = [0];
    tree.headers.start = [0];
    store.setState(tree);
    store.getState().deleteMove([2]);
    expect(store.getState().position).toEqual([0]);
    expect(store.getState().headers.start).toEqual([0]);
    expect(store.getState().currentNode().san).toBe("e4");
});

test("deleting within another branch leaves current and saved paths unchanged", () => {
    const tree = variationFixture();
    tree.position = [1, 0];
    tree.headers.start = [1, 0];
    store.setState(tree);
    store.getState().deleteMove([2, 0]);
    expect(store.getState().position).toEqual([1, 0]);
    expect(store.getState().headers.start).toEqual([1, 0]);
    expect(store.getState().currentNode().fen).toBe(tree.root.children[1].children[0].fen);
});

test("saved start is rebased even when the current selection is the parent", () => {
    const tree = variationFixture();
    tree.headers.start = [2, 0];
    store.setState(tree);
    store.getState().deleteMove([0]);
    expect(store.getState().position).toEqual([]);
    expect(store.getState().headers.start).toEqual([1, 0]);
    expect(store.getState().currentNode().fen).toBe(tree.root.fen);
});

test("should handle setAnnotation", () => {
    store.setState({ ...treeE4D5(), position: [0] });
    store.getState().setAnnotation("!");

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        dirty: true,
        position: [0],
        root: {
            ...treeE4D5().root,
            children: [
                {
                    ...treeE4D5().root.children[0],
                    annotations: ["!"],
                },
            ],
        },
    });
});

test("should handle setComment", () => {
    store.setState({ ...treeE4D5(), position: [0] });
    store.getState().setComment("test");

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        dirty: true,
        position: [0],
        root: {
            ...treeE4D5().root,
            children: [
                {
                    ...treeE4D5().root.children[0],
                    comment: "test",
                },
            ],
        },
    });
});

test("should handle setFen", () => {
    store.setState({ ...treeE4D5(), position: [0] });
    store.getState().setFen("rnbq1bnr/ppppkppp/8/4p3/4P3/8/PPPPKPPP/RNBQ1BNR w - - 2 3");

    expect(getNewState()).toStrictEqual({
        ...defaultTree(),
        dirty: true,
        root: {
            ...defaultTree().root,
            fen: "rnbq1bnr/ppppkppp/8/4p3/4P3/8/PPPPKPPP/RNBQ1BNR w - - 2 3",
            // fullmove 3, white to move — the root agrees with the fen (T-23)
            halfMoves: 4,
        },
    });
});

test("should handle setScore", () => {
    store.setState({ ...treeE4D5(), position: [0] });
    store.getState().setScore({
        value: {
            type: "mate",
            value: 1,
        },
        wdl: null,
    });

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        dirty: true,
        position: [0],
        root: {
            ...treeE4D5().root,
            children: [
                {
                    ...treeE4D5().root.children[0],
                    score: {
                        value: {
                            type: "mate",
                            value: 1,
                        },
                        wdl: null,
                    },
                },
            ],
        },
    });
});

test("should handle setShapes", () => {
    store.setState({ ...treeE4D5(), position: [0] });
    store.getState().setShapes([
        {
            brush: "red",
            orig: "e4",
            dest: "d5",
        },
    ]);

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        dirty: true,
        position: [0],
        root: {
            ...treeE4D5().root,
            children: [
                {
                    ...treeE4D5().root.children[0],
                    shapes: [
                        {
                            brush: "red",
                            orig: "e4",
                            dest: "d5",
                        },
                    ],
                },
            ],
        },
    });
});

test("setShapes toggles a matching shape off and adds a non-matching one", () => {
    store.setState({ ...treeE4D5(), position: [0] });
    store.getState().setShapes([{ brush: "red", orig: "e4", dest: "d5" }]);
    // The same shape again toggles it off: orig and dest both match.
    store.getState().setShapes([{ brush: "red", orig: "e4", dest: "d5" }]);
    expect(store.getState().currentNode().shapes).toEqual([]);
    // Re-add it, then add a shape whose orig matches but dest differs — a new shape,
    // so the `&&` predicate must not match on the first comparison alone.
    store.getState().setShapes([{ brush: "red", orig: "e4", dest: "d5" }]);
    store.getState().setShapes([{ brush: "blue", orig: "e4", dest: "d6" }]);
    expect(store.getState().currentNode().shapes).toEqual([
        { brush: "red", orig: "e4", dest: "d5" },
        { brush: "blue", orig: "e4", dest: "d6" },
    ]);
});

test("should handle addAnalysis", () => {
    store.setState({ ...treeE4D5(), position: [0] });
    store.getState().addAnalysis([
        {
            best: [
                {
                    depth: 1,
                    multipv: 1,
                    nodes: 1,
                    score: {
                        value: {
                            type: "cp",
                            value: 10,
                        },
                        wdl: null,
                    },
                    nps: 1000,
                    sanMoves: ["e4"],
                    uciMoves: ["e2e4"],
                },
            ],
            novelty: false,
            is_sacrifice: false,
        },
        {
            best: [
                {
                    depth: 1,
                    multipv: 1,
                    nodes: 1,
                    score: {
                        value: {
                            type: "cp",
                            value: 20,
                        },
                        wdl: null,
                    },
                    nps: 1000,
                    sanMoves: ["d5"],
                    uciMoves: ["d7d5"],
                },
            ],
            novelty: false,
            is_sacrifice: false,
        },
    ]);

    expect(getNewState()).toStrictEqual({
        ...treeE4D5(),
        dirty: true,
        position: [0],
        root: {
            ...treeE4D5().root,
            children: [
                {
                    ...treeE4D5().root.children[0],
                    score: {
                        value: {
                            type: "cp",
                            value: 20,
                        },
                        wdl: null,
                    },
                },
            ],
            score: {
                value: {
                    type: "cp",
                    value: 10,
                },
                wdl: null,
            },
        },
    });
});

test("should handle promoteVariation", () => {
    store.setState(treeE4D5Nf3());
    store.getState().promoteVariation([1]);

    expect(getNewState()).toStrictEqual({
        ...treeE4D5Nf3(),
        dirty: true,
        position: [0],
        root: {
            ...treeE4D5Nf3().root,
            children: [
                {
                    ...treeE4D5Nf3().root.children[1],
                },
                {
                    ...treeE4D5Nf3().root.children[0],
                },
            ],
        },
    });
});

function treeFrom(tokens: PgnToken[], fen = INITIAL_FEN): TreeState {
    const { root } = innerParsePgn(tokens, fen, 0);
    return { ...defaultTree(fen), root };
}

const sanToken = (value: string): PgnToken => ({ type: "San", value });
const openToken = (): PgnToken => ({ type: "ParenOpen" });
const closeToken = (): PgnToken => ({ type: "ParenClose" });

afterEach(() => {
    vi.unstubAllGlobals();
});

const moveEntry = (uci: string, san: string, cp: number) => ({
    depth: 1,
    multipv: 1,
    nodes: 1,
    nps: 1000,
    score: { value: { type: "cp" as const, value: cp }, wdl: null },
    sanMoves: [san],
    uciMoves: [uci],
});

test("currentNode and getNode resolve paths", () => {
    store.setState(treeE4D5());
    expect(store.getState().currentNode().san).toBe("d5");
    expect(store.getState().getNode([0])?.san).toBe("e4");
    expect(store.getState().getNode([0, 0])?.san).toBe("d5");
});

test("goToAnnotation finds the next node with a matching annotation and colour", () => {
    const tree = treeE4D5();
    tree.root.children[0].annotations = ["?!"];
    tree.root.children[0].children[0].annotations = ["!"];
    store.setState({ ...tree, position: [] });

    store.getState().goToAnnotation("!", "black");
    expect(store.getState().position).toEqual([0, 0]);

    store.getState().goToAnnotation("?!", "white");
    expect(store.getState().position).toEqual([0]);
});

test("goToAnnotation skips a matching annotation on the wrong colour", () => {
    const tree = treeE4D5();
    tree.root.children[0].annotations = ["!"];
    tree.root.children[0].children[0].annotations = ["!"];
    store.setState({ ...tree, position: [] });

    // For black, the e4 node (halfMoves 1) fails the colour parity, so the scan
    // continues past a matching annotation to the d5 node (halfMoves 2), which matches.
    store.getState().goToAnnotation("!", "black");
    expect(store.getState().position).toEqual([0, 0]);
});

test("should handle setPracticePath", () => {
    store.setState(treeE4D5());
    store.getState().setPracticePath([0, 0]);
    expect(store.getState().practicePath).toEqual([0, 0]);
});

test("nextBranch and previousBranch cycle through the siblings", () => {
    const tree = treeFrom([
        sanToken("e4"),
        openToken(),
        sanToken("d4"),
        closeToken(),
        openToken(),
        sanToken("c4"),
        closeToken(),
    ]);
    store.setState({ ...tree, position: [0] });

    store.getState().nextBranch();
    expect(store.getState().position).toEqual([1]);

    store.getState().nextBranch();
    expect(store.getState().position).toEqual([2]);

    store.getState().nextBranch();
    expect(store.getState().position).toEqual([0]);

    store.getState().previousBranch();
    expect(store.getState().position).toEqual([2]);
});

test("branch navigation does nothing at the root", () => {
    store.setState({ ...treeE4D5(), position: [] });
    store.getState().nextBranch();
    expect(store.getState().position).toEqual([]);
});

test("nextBranch steps into the children of the selected move when it branches", () => {
    const tree = treeFrom([
        sanToken("e4"),
        sanToken("e5"),
        sanToken("Nf3"),
        openToken(),
        sanToken("Bc4"),
        closeToken(),
    ]);
    store.setState({ ...tree, position: [0, 0] });

    store.getState().nextBranch();
    expect(store.getState().position).toEqual([0, 0, 0]);

    store.getState().nextBranch();
    expect(store.getState().position).toEqual([0, 0, 1]);

    store.getState().previousBranch();
    expect(store.getState().position).toEqual([0, 0, 0]);
});

test("nextBranching jumps to the next branching node", () => {
    const tree = treeFrom([sanToken("e4"), sanToken("e5"), sanToken("Nf3"), sanToken("Nc6")]);
    store.setState({ ...tree, position: [] });

    store.getState().nextBranching();
    expect(store.getState().position).toEqual([0, 0, 0, 0]);
});

test("nextBranching stays put when the current node branches or ends", () => {
    const tree = treeFrom([sanToken("e4"), openToken(), sanToken("d4"), closeToken()]);
    store.setState({ ...tree, position: [] });
    store.getState().nextBranching();
    expect(store.getState().position).toEqual([0]);

    store.setState({ ...tree, position: [0] });
    store.getState().nextBranching();
    expect(store.getState().position).toEqual([0]);
});

test("previousBranching jumps back to the parent branching point", () => {
    const tree = treeFrom([sanToken("e4"), sanToken("e5"), sanToken("Nf3"), sanToken("Nc6")]);
    store.setState({ ...tree, position: [0, 0, 0] });

    store.getState().previousBranching();
    expect(store.getState().position).toEqual([]);
});

test("previousBranching does not move on a node without children", () => {
    const tree = treeFrom([sanToken("e4"), sanToken("e5")]);
    store.setState({ ...tree, position: [0, 0] });

    store.getState().previousBranching();
    expect(store.getState().position).toEqual([0, 0]);
});

test("appendMove appends to the end of the main line", () => {
    store.setState(treeE4D5());
    store.getState().appendMove({ payload: parseUci("g1f3")! });

    expect(store.getState().position).toEqual([0, 0, 0]);
    expect(store.getState().currentNode().san).toBe("Nf3");
    expect(store.getState().dirty).toBe(true);
});

test("promoteToMainline promotes every branch on the way", () => {
    store.setState(treeE4D5Nf3());
    store.getState().promoteToMainline([1]);

    expect(store.getState().position).toEqual([0]);
    expect(store.getState().root.children.map((c) => c.san)).toEqual(["Nf3", "e4"]);
});

test("copyPgn writes the pgn of the current tree to the clipboard", () => {
    const writeText = vi.fn<(text: string) => void>();
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    store.setState(treeE4D5());

    store.getState().copyPgn();

    expect(writeText).toHaveBeenCalledOnce();
    expect(writeText.mock.calls[0][0]).toContain("e4");
});

test("copyVariationPgn writes the pgn of the requested variation", () => {
    const writeText = vi.fn<(text: string) => void>();
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    store.setState(treeE4D5Nf3());

    store.getState().copyVariationPgn([1]);

    expect(writeText).toHaveBeenCalledOnce();
    expect(writeText.mock.calls[0][0]).toContain("Nf3");
});

test("setResult, setReportInProgress and clearShapes update the state", () => {
    store.setState({ ...treeE4D5(), position: [0] });
    store.getState().setResult("1-0");
    expect(store.getState().headers.result).toBe("1-0");

    store.getState().setReportInProgress(true);
    expect(store.getState().report.inProgress).toBe(true);

    store.getState().setShapes([{ orig: "e4", dest: "e5", brush: "red" }]);
    expect(store.getState().currentNode().shapes).toHaveLength(1);

    store.getState().clearShapes();
    expect(store.getState().currentNode().shapes).toEqual([]);
});

test("clearShapes leaves the tree untouched without shapes", () => {
    store.setState({ ...treeE4D5(), position: [0] });
    store.getState().clearShapes();
    expect(store.getState().dirty).toBe(false);
});

test("setShapes removes a shape that is already present", () => {
    store.setState({ ...treeE4D5(), position: [0] });
    store.getState().setShapes([{ orig: "e4", dest: "e5", brush: "red" }]);
    store.getState().setShapes([{ orig: "e4", dest: "e5", brush: "red" }]);

    expect(store.getState().currentNode().shapes).toEqual([]);
});

test("makeMove accepts san strings", () => {
    store.getState().makeMove({ payload: "e4" });

    expect(store.getState().currentNode().san).toBe("e4");
});

test("makeMove ignores unparsable san strings", () => {
    store.getState().makeMove({ payload: "Zz9" });

    expect(store.getState().root.children).toEqual([]);
});

test("makeMove ignores a node with an unreadable fen", () => {
    const tree = treeE4D5();
    tree.root.fen = "garbage";
    store.setState({ ...tree, position: [] });

    store.getState().makeMove({ payload: "e4" });
    expect(store.getState().root.children[0].children).toHaveLength(1);
});

test("makeMove ignores illegal moves", () => {
    store.getState().makeMove({ payload: parseUci("d5d4")! });

    expect(store.getState().root.children).toEqual([]);
});

test("makeMove ignores an illegal move that still renders a SAN", () => {
    // e2e5 is illegal from the start, but makeSan renders it as "e5" — the
    // boundary must reject it (T-22), not create a node with a plausible SAN.
    store.getState().makeMove({ payload: parseUci("e2e5")! });

    expect(store.getState().root.children).toEqual([]);
});

test("makeMoves stops at the first rejected token", () => {
    // e2e5 and d7d4 are illegal but parse as UCI. Without the isLegal gate the
    // local position plays both (the turn flips back to White), so d2d3 would
    // parse against the drifted board and be created at the root the boundary
    // never touched.
    store.getState().makeMoves({ payload: ["e2e5", "d7d4", "d2d3"] });

    expect(store.getState().root.children).toEqual([]);
});

test("makeMove prepends main line moves", () => {
    store.setState(treeFrom([sanToken("e4")]));
    store.getState().makeMove({ payload: parseUci("d2d4")!, mainline: true });

    expect(store.getState().root.children.map((c) => c.san)).toEqual(["d4", "e4"]);
    expect(store.getState().position).toEqual([0]);
});

test("makeMove can leave the position alone", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")!, changePosition: false });

    expect(store.getState().position).toEqual([]);
    expect(store.getState().root.children[0].san).toBe("e4");
});

test("makeMove stores the clock in centiseconds", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")!, clock: ms(180000) });

    expect(store.getState().currentNode().clock).toBe(180);
});

test("makeMove sets the result of a checkmate", () => {
    store.setState({ ...defaultTree("6k1/5ppp/8/8/8/8/8/R6K w - - 0 1") });
    store.getState().makeMove({ payload: parseUci("a1a8")! });

    expect(store.getState().headers.result).toBe("1-0");
});

test("makeMove sets the result of a stalemate", () => {
    store.setState({ ...defaultTree("k7/8/1Q6/8/8/8/8/7K w - - 0 1") });
    store.getState().makeMove({ payload: parseUci("b6c7")! });

    expect(store.getState().headers.result).toBe("1/2-1/2");
});

test("makeMove sets the result of insufficient material", () => {
    store.setState({ ...defaultTree("7k/8/8/8/8/8/3n4/4K3 w - - 0 1") });
    store.getState().makeMove({ payload: parseUci("e1d2")! });

    expect(store.getState().headers.result).toBe("1/2-1/2");
});

test("makeMove does not touch the result when headers are frozen", () => {
    store.setState({ ...defaultTree("6k1/5ppp/8/8/8/8/8/R6K w - - 0 1") });
    store.getState().makeMove({ payload: parseUci("a1a8")!, changeHeaders: false });

    expect(store.getState().headers.result).toBe("*");
});

test("makeMove sets the result on a threefold repetition", () => {
    store.getState().makeMoves({
        payload: ["Nf3", "Nf6", "Ng1", "Ng8", "Nf3", "Nf6", "Ng1", "Ng8"],
    });

    expect(store.getState().headers.result).toBe("1/2-1/2");
});

test("makeMove sets the result when the fifty move rule is reached", () => {
    store.setState({ ...defaultTree("4k3/8/8/8/8/8/8/4K2R w - - 99 60") });
    store.getState().makeMove({ payload: parseUci("h1h2")! });

    expect(store.getState().headers.result).toBe("1/2-1/2");
});

test("makeMoves stops at the first unparsable move", () => {
    store.getState().makeMoves({ payload: ["e4", "Zz9", "d5"] });

    expect(store.getState().root.children[0].children).toEqual([]);
});

test("makeMoves works on a node with an unreadable fen", () => {
    const tree = treeE4D5();
    tree.root.fen = "garbage";
    store.setState({ ...tree, position: [] });

    store.getState().makeMoves({ payload: ["e4"] });
    expect(store.getState().root.children[0].children).toHaveLength(1);
});

test("addAnalysis annotates a mistake and adds the previous best move as a variation", () => {
    store.setState({ ...treeFrom([sanToken("e4")]), position: [0] });
    store.getState().addAnalysis(
        [
            {
                best: [
                    {
                        ...moveEntry("d2d4", "d4", 500),
                        sanMoves: ["d4", "d5"],
                        uciMoves: ["d2d4", "d7d5"],
                    },
                ],
                novelty: false,
                is_sacrifice: false,
            },
            {
                best: [moveEntry("e2e4", "e4", -500)],
                novelty: true,
                is_sacrifice: false,
            },
        ],
        { showVariations: true },
    );

    const node = store.getState().root.children[0];
    expect(node.score?.value).toEqual({ type: "cp", value: -500 });
    expect(node.annotations).toContain("N");
    expect(node.annotations.some((a) => ["??", "?", "?!"].includes(a))).toBe(true);
    expect(store.getState().root.children.map((c) => c.san)).toEqual(["e4", "d4"]);
    expect(store.getState().root.children[1].children.map((c) => c.san)).toEqual(["d5"]);
});

test("addAnalysis does nothing when a step has no best move", () => {
    store.setState({ ...treeFrom([sanToken("e4")]), position: [0] });
    store.getState().addAnalysis([{ best: [], novelty: false, is_sacrifice: false }]);

    expect(store.getState().root.score).toBeNull();
});

test("addAnalysis skips nodes at the end of the game", () => {
    store.setState({ ...defaultTree("6k1/5ppp/8/8/8/8/8/R6K w - - 0 1") });
    store.getState().makeMove({ payload: parseUci("a1a8")! });
    store.getState().addAnalysis([
        { best: [moveEntry("a1a8", "Ra8", 10)], novelty: false, is_sacrifice: false },
        { best: [moveEntry("a1a8", "Ra8", 10)], novelty: false, is_sacrifice: false },
    ]);

    expect(store.getState().root.children[0].score).toBeNull();
});

test("addAnalysis stops when the analysis is longer than the main line", () => {
    store.setState({ ...treeE4D5(), position: [0, 0] });
    store.getState().addAnalysis([
        { best: [moveEntry("e2e4", "e4", 10)], novelty: false, is_sacrifice: false },
        { best: [moveEntry("d7d5", "d5", 10)], novelty: false, is_sacrifice: false },
        { best: [moveEntry("g1f3", "Nf3", 10)], novelty: false, is_sacrifice: false },
    ]);

    expect(store.getState().root.children[0].children[0].children).toEqual([]);
});

test("addAnalysis does not duplicate a best move that is already the played child", () => {
    // The root's only child is d4 and the analysis's previous-best move is d4 too,
    // so addBestMoveVariation finds the existing child and pushes no variation.
    store.setState({ ...treeFrom([sanToken("d4")]), position: [0] });
    store.getState().addAnalysis(
        [
            {
                best: [
                    {
                        ...moveEntry("d2d4", "d4", 500),
                        sanMoves: ["d4", "d5"],
                        uciMoves: ["d2d4", "d7d5"],
                    },
                ],
                novelty: false,
                is_sacrifice: false,
            },
            {
                best: [moveEntry("e2e4", "e4", -500)],
                novelty: false,
                is_sacrifice: false,
            },
        ],
        { showVariations: true },
    );

    expect(store.getState().root.children.map((child) => child.san)).toEqual(["d4"]);
});

test("addAnalysis reuses a castled child when the best move castles with the other shape", () => {
    // The existing child castles king-to-rook (the e1h1 shape parseSan yields);
    // the analysis best move is king-to-target (e1g1, the UCI shape). Both
    // render "O-O", so the boundary's SAN key must reuse the child (T-3).
    const fen = "r3k2r/pppppppp/8/8/8/8/PPPPPPPP/R3K2R w KQkq - 0 1";
    const tree = { ...defaultTree(fen) };
    // createChildNode pushes the child itself — the boundary owns the insert.
    const child = createChildNode(tree.root, parseUci("e1h1")!)!;
    expect(child.node.san).toBe("O-O");

    store.setState(tree);
    store.getState().addAnalysis(
        [
            {
                best: [{ ...moveEntry("e1g1", "O-O", 500), sanMoves: ["O-O"], uciMoves: ["e1g1"] }],
                novelty: false,
                is_sacrifice: false,
            },
            { best: [moveEntry("e7e5", "e5", -500)], novelty: false, is_sacrifice: false },
        ],
        { showVariations: true },
    );

    expect(store.getState().root.children.map((child) => child.san)).toEqual(["O-O"]);
    // The reused child takes the 500 → −500 trend as a mistake annotation; a
    // geometry dedup key would drift this fixture off the reuse path.
    expect(store.getState().root.children[0].annotations).toContain("??");
});

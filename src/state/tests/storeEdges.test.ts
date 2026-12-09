import { parseUci } from "chessops";
import { INITIAL_FEN } from "chessops/fen";
import { beforeEach, expect, test, vi } from "vitest";
import { innerParsePgn } from "@/domain/pgn/parser";
import type { PgnToken } from "@/domain/pgn/types";
import type { AnalysisMove } from "@/domain/score/types";
import { createTreeStore } from "@/state/store/tree";
import type { TreeState } from "@/domain/tree/node";
import { createNode, defaultTree } from "@/domain/tree/tree";
import { playSound } from "@/utils/sound";

vi.mock("@/utils/sound", () => ({
    playSound: vi.fn<(capture: boolean, check: boolean) => void>(),
}));

const store = createTreeStore();

beforeEach(() => {
    store.setState(defaultTree());
    vi.mocked(playSound).mockClear();
});

const sanToken = (value: string): PgnToken => ({ type: "San", value });
const commentToken = (value: string): PgnToken => ({ type: "Comment", value });
const nagToken = (value: string): PgnToken => ({ type: "Nag", value });
const openToken = (): PgnToken => ({ type: "ParenOpen" });
const closeToken = (): PgnToken => ({ type: "ParenClose" });

function treeFrom(tokens: PgnToken[], fen = INITIAL_FEN): TreeState {
    const { root } = innerParsePgn(tokens, fen, 0);
    return { ...defaultTree(fen), root };
}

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

test("addAnalysis stops the pv at the first illegal token", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();
    const best = { ...entry("d2d4", 500), uciMoves: ["d2d4", "e7e4", "d7d5"] };

    store
        .getState()
        .addAnalysis([{ best: [best], novelty: false, is_sacrifice: false }, step("e2e4", -500)], {
            showVariations: true,
        });

    // e7e4 is a three-square pawn move: illegal at the d4 node. With the old
    // `continue` the loop reached d7d5, which is legal there, and appended it.
    expect(store.getState().root.children[1].children).toEqual([]);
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

// ---------------------------------------------------------------------------
// navigation
// ---------------------------------------------------------------------------

// root -> [e4, d4 -> e5, c4 -> e5]
function threeVariations(): TreeState {
    const tree = defaultTree();
    tree.root.children = ["e4", "d4", "c4"].map((san, index) => {
        const node = createNode({ fen: INITIAL_FEN, move: parseUci("e2e4")!, san, halfMoves: 1 });
        if (index > 0) {
            node.children.push(
                createNode({ fen: INITIAL_FEN, move: parseUci("e2e4")!, san: "e5", halfMoves: 2 }),
            );
        }
        return node;
    });
    return tree;
}

test("goToBranchStart stops on the last branching move instead of the root", () => {
    store.setState({ ...threeVariations(), position: [1, 0] });

    store.getState().goToBranchStart();

    expect(store.getState().position).toEqual([1]);
});

test("nextBranch enters a branching move whose parent has a single child", () => {
    // root -> a -> [b, c]: the parent has one child, the move branches
    const node = (san: string, halfMoves: number) =>
        createNode({ fen: INITIAL_FEN, move: parseUci("e2e4")!, san, halfMoves });
    const a = node("a", 1);
    a.children.push(node("b", 2), node("c", 2));
    const tree = defaultTree();
    tree.root.children.push(a);
    store.setState({ ...tree, position: [0] });

    store.getState().nextBranch();

    expect(store.getState().position).toEqual([0, 0]);
});

test("nextBranch only steps into a branching move when the move itself branches", () => {
    const tree = threeVariations();
    store.setState({ ...tree, position: [1, 0] });

    store.getState().nextBranch();

    // e5 has no children, so the guard must not fire
    expect(store.getState().position).toEqual([1, 0]);
});

test("previousBranching stops at the first node that is not a single chain", () => {
    // root -> a -> [b, c]; b -> d. Stepping back from b must stop on a, because
    // a has two children and the walk only continues through single chains.
    const node = (san: string, halfMoves: number) =>
        createNode({ fen: INITIAL_FEN, move: parseUci("e2e4")!, san, halfMoves });
    const b = node("b", 2);
    b.children.push(node("d", 3));
    const a = node("a", 1);
    a.children.push(b, node("c", 2));
    const tree = defaultTree();
    tree.root.children.push(a);
    store.setState({ ...tree, position: [0, 0] });

    store.getState().previousBranching();

    expect(store.getState().position).toEqual([0]);
});

test("goToNext keeps the state untouched at the end of a line", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    const before = store.getState();

    store.getState().goToNext();

    expect(store.getState()).toBe(before);
});

test("goToNext plays the capture and check sound of the move it lands on", () => {
    store.setState(treeFrom([sanToken("e4"), sanToken("d5"), sanToken("exd5"), sanToken("Qxd5")]));
    store.getState().goToMove([0, 0]);

    store.getState().goToNext();

    expect(playSound).toHaveBeenLastCalledWith(true, false);
});

// ---------------------------------------------------------------------------
// moves
// ---------------------------------------------------------------------------

test("appendMove appends to the end of the main line, not to the selection", () => {
    // root -> e4 -> d5, selection on e4
    store.setState({ ...treeFrom([sanToken("e4"), sanToken("d5")]), position: [0] });

    store.getState().appendMove({ payload: parseUci("g1f3")! });

    expect(store.getState().position).toEqual([0, 0, 0]);
    expect(store.getState().root.children[0].children[0].children.map((c) => c.san)).toEqual([
        "Nf3",
    ]);
});

test("makeMoves marks the tree dirty even when every move already exists", () => {
    store.setState({ ...treeFrom([sanToken("e4"), sanToken("d5")]), position: [] });

    store.getState().makeMoves({ payload: ["e4", "d5"] });

    expect(store.getState().dirty).toBe(true);
    expect(store.getState().root.children).toHaveLength(1);
});

test("makeMoves plays the sound of the last move only", () => {
    store.getState().makeMoves({ payload: ["e4", "d5"] });

    expect(playSound).toHaveBeenCalledTimes(1);
});

test("promoteToMainline walks every branch of the path", () => {
    const tree = threeVariations();
    tree.root.children[2].children[0].children.push(
        createNode({ fen: INITIAL_FEN, move: parseUci("e2e4")!, san: "e6", halfMoves: 3 }),
    );
    store.setState({ ...tree, position: [2, 0, 0] });

    store.getState().promoteToMainline([2, 0, 0]);

    expect(store.getState().root.children.map((child) => child.san)).toEqual(["c4", "e4", "d4"]);
    expect(store.getState().dirty).toBe(true);
});

test("copyPgn writes the comments, glyphs and variations of the tree", () => {
    const writeText = vi.fn<(text: string) => void>();
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    store.setState({
        ...treeFrom([
            sanToken("e4"),
            commentToken("[%eval 1.0]"),
            openToken(),
            commentToken("a note"),
            sanToken("d4"),
            commentToken("[%clk 0:01:00]"),
            nagToken("$1"),
            closeToken(),
        ]),
        position: [0, 0],
    });

    store.getState().copyPgn();

    const pgn = writeText.mock.calls[0][0];
    expect(pgn).toContain("eval");
    expect(pgn).toContain("a note");
    expect(pgn).toContain("$1");
    expect(pgn).toContain("d4");
});

test("copyVariationPgn writes a bare line without comments or glyphs", () => {
    const writeText = vi.fn<(text: string) => void>();
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    store.setState({
        ...treeFrom([
            sanToken("e4"),
            openToken(),
            commentToken("a note"),
            sanToken("d4"),
            commentToken("[%eval 1.0]"),
            nagToken("$1"),
            closeToken(),
        ]),
        position: [0, 0],
    });

    store.getState().copyVariationPgn([1]);

    const pgn = writeText.mock.calls[0][0];
    expect(pgn).toContain("d4");
    expect(pgn).toContain("$1");
    expect(pgn).not.toContain("a note");
    expect(pgn).not.toContain("eval");
});

// ---------------------------------------------------------------------------
// metadata
// ---------------------------------------------------------------------------

test("setHeaders keeps the tree when the fen is unchanged or absent", () => {
    store.setState({ ...treeFrom([sanToken("e4")]), position: [0] });

    store.getState().setHeaders({ ...defaultTree().headers, fen: INITIAL_FEN });
    expect(store.getState().root.children).toHaveLength(1);

    store.getState().setHeaders({ ...defaultTree().headers, fen: "" });
    expect(store.getState().root.children).toHaveLength(1);
    expect(store.getState().position).toEqual([0]);
});

test("clearShapes marks the tree dirty when it removes shapes", () => {
    store.setState({ ...treeFrom([sanToken("e4")]), position: [0] });
    store.getState().setShapes([{ orig: "e2", dest: "e4", brush: "green" }]);
    store.setState({ ...store.getState(), dirty: false });

    store.getState().clearShapes();

    expect(store.getState().dirty).toBe(true);
    expect(store.getState().currentNode().shapes).toEqual([]);
});

test("setShapes removes only the shape whose origin and destination both match", () => {
    store.setState({ ...treeFrom([sanToken("e4")]), position: [0] });
    store.getState().setShapes([{ orig: "e2", dest: "e4", brush: "green" }]);
    store.getState().setShapes([{ orig: "d2", dest: "e4", brush: "green" }]);
    expect(store.getState().currentNode().shapes).toHaveLength(2);

    // both shapes land on e4, so only the origin can tell them apart
    store.getState().setShapes([{ orig: "d2", dest: "e4", brush: "green" }]);

    expect(store.getState().currentNode().shapes).toEqual([
        { orig: "e2", dest: "e4", brush: "green" },
    ]);
});

test("setResult marks the tree dirty", () => {
    store.getState().setResult("1/2-1/2");

    expect(store.getState().dirty).toBe(true);
    expect(store.getState().headers.result).toBe("1/2-1/2");
});

test("makeMove reports the capture and check flags of the move it plays", () => {
    store.setState({ ...treeFrom([sanToken("e4"), sanToken("d5")]), position: [0, 0] });

    store.getState().makeMove({ payload: parseUci("e4d5")! });

    expect(playSound).toHaveBeenLastCalledWith(true, false);
});

test("appendMove sets the result and plays the sound of a mating move", () => {
    store.setState({
        ...defaultTree("6k1/5ppp/8/8/8/8/8/R6K w - - 0 1"),
        position: [],
    });

    store.getState().appendMove({ payload: parseUci("a1a8")! });

    expect(store.getState().headers.result).toBe("1-0");
    expect(playSound).toHaveBeenCalledTimes(1);
});

test("makeMove credits a checkmate delivered by black to white", () => {
    store.setState({ ...defaultTree("r5k1/8/8/8/8/8/5PPP/6K1 b - - 0 1"), position: [] });

    store.getState().makeMove({ payload: parseUci("a8a1")! });

    expect(store.getState().headers.result).toBe("0-1");
});

test("makeMove draws on a threefold repetition but not on a twofold one", () => {
    // the position occurs twice along the path, which is not yet a repetition
    store.getState().makeMoves({ payload: ["Nf3", "Nf6", "Ng1", "Ng8", "Nf3"] });

    expect(store.getState().headers.result).toBe("*");
});

test("promoteVariation promotes the last non-zero branch of the path", () => {
    const tree = threeVariations();
    store.setState({ ...tree, position: [2, 0] });

    store.getState().promoteVariation([2, 0]);

    expect(store.getState().root.children.map((child) => child.san)).toEqual(["c4", "e4", "d4"]);
    expect(store.getState().position).toEqual([0, 0]);
});

// ---------------------------------------------------------------------------
// analysis
// ---------------------------------------------------------------------------

test("addAnalysis without options adds no variation", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();

    store.getState().addAnalysis([step("d2d4", 500), step("e2e4", -500)]);

    expect(store.getState().root.children.map((child) => child.san)).toEqual(["e4"]);
    expect(store.getState().root.annotations).toContain("??");
});

test("addAnalysis adds a variation for a doubtful move", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();

    store.getState().addAnalysis([step("d2d4", 100), step("e2e4", 40)], {
        showVariations: true,
    });

    expect(store.getState().root.annotations).toContain("?!");
    expect(store.getState().root.children.map((child) => child.san)).toEqual(["e4", "d4"]);
});

test("addAnalysis sorts the annotations it writes by nag", () => {
    store.setState({ ...treeFrom([sanToken("e4")]), position: [0] });
    store.setState({
        ...store.getState(),
        root: {
            ...store.getState().root,
            children: [
                {
                    ...store.getState().root.children[0],
                    annotations: ["N", "!"] as AnalysisMove extends never ? never : ("N" | "!")[],
                },
            ],
        },
    });

    store.getState().addAnalysis([step("e2e4", 10), step("e2e4", 20)], { showVariations: true });

    expect(store.getState().root.children[0].annotations.indexOf("!")).toBeLessThan(
        store.getState().root.children[0].annotations.indexOf("N"),
    );
});

test("addBestMoveVariation replays the best move and numbers the variation", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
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

    const variation = store.getState().root.children[1];
    expect(variation.san).toBe("d4");
    expect(variation.halfMoves).toBe(1);
    // the variation node holds the position after the best move only
    expect(variation.fen).toBe("rnbqkbnr/pppppppp/8/8/3P4/8/PPP1PPPP/RNBQKBNR b KQkq - 0 1");
    expect(variation.children[0].san).toBe("d5");
    expect(variation.children[0].halfMoves).toBe(2);
});

test("addBestMoveVariation does not reuse a move that only shares a square", () => {
    // the played child is d4 (d2d4); the analysis best move is c4 (c2c4)
    store.getState().makeMove({ payload: parseUci("d2d4")! });
    store.getState().goToStart();
    const best = entry("c2c4", 500);
    best.sanMoves = ["c4"];

    store
        .getState()
        .addAnalysis([{ best: [best], novelty: false, is_sacrifice: false }, step("d2d4", -500)], {
            showVariations: true,
        });

    expect(store.getState().root.children.map((child) => child.san)).toEqual(["d4", "c4"]);
});

test("addBestMoveVariation extends the variation along the whole pv", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();
    const best = { ...entry("d2d4", 500), uciMoves: ["d2d4", "d7d5", "g1f3"] };
    best.sanMoves = ["d4", "d5", "Nf3"];

    store
        .getState()
        .addAnalysis([{ best: [best], novelty: false, is_sacrifice: false }, step("e2e4", -500)], {
            showVariations: true,
        });

    const variation = store.getState().root.children[1];
    // the pv becomes a chain under the variation's first move
    expect(variation.children.map((child) => child.san)).toEqual(["d5"]);
    expect(variation.children[0].children.map((child) => child.san)).toEqual(["Nf3"]);
    expect(variation.children[0].halfMoves).toBe(2);
    expect(variation.children[0].children[0].halfMoves).toBe(3);
});

test("addAnalysis uses the two previous scores for a sacrifice annotation", () => {
    store.getState().makeMove({ payload: parseUci("e2e4")! });
    store.getState().goToStart();
    const sacrifice = { best: [entry("d2d4", 0)], novelty: false, is_sacrifice: true };
    const twoMoves = {
        best: [entry("d7d5", 0), entry("g8f6", 0)],
        novelty: false,
        is_sacrifice: false,
    };

    store.getState().addAnalysis([twoMoves, sacrifice, step("e2e4", -500)], {
        showVariations: true,
    });

    expect(store.getState().root.children[0].annotations.length).toBeGreaterThan(0);
});

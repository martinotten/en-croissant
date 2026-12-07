import { makeUci, parseSquare, parseUci } from "chessops";
import { INITIAL_FEN } from "chessops/fen";
import { expect, test, vi } from "vitest";
import { parsePgnTokens } from "@/domain/pgn/parser";
import { CommandError } from "@/application/errors";
import { ANNOTATION_INFO } from "@/presentation/annotation";
import { type Annotation, isBasicAnnotation } from "@/domain/annotation/annotation";
import { NAG_INFO } from "@/domain/pgn/nag";
import {
    defaultPGN,
    getGameStats,
    getLastMainlinePosition,
    getMainLine,
    getMaterialDiff,
    getMoveDestination,
    getMoveText,
    getOpening,
    getPGN,
    getVariationLine,
    hasMorePriority,
    headersToPGN,
    makeClk,
    makeLan,
    parseKeyboardMove,
    parsePGN,
    stripClock,
    uciNormalize,
} from "../chess";
import { positionFromFen } from "../chessops";
import type { GameHeaders } from "@/domain/game/headers";
import type { TreeNode } from "@/domain/tree/node";

const { lexPgn, getOpeningFromFens } = vi.hoisted(() => ({
    lexPgn: vi.fn<(pgn: string) => Promise<{ status: "ok"; data: unknown[] }>>(),
    getOpeningFromFens:
        vi.fn<
            (
                fens: string[],
            ) => Promise<{ status: "ok"; data: string } | { status: "error"; error: string }>
        >(),
}));

vi.mock("@/bindings", () => ({ commands: { lexPgn, getOpeningFromFens } }));
vi.mock("@tauri-apps/plugin-log", () => ({
    error: vi.fn<(message: string) => Promise<void>>(),
}));
vi.mock("@/adapters/feedback/mantineFeedback", () => ({
    mantineFeedback: { show: vi.fn<(id: unknown, notification: unknown) => void>() },
}));

type HeaderToken = {
    type: "Header";
    value: { tag: string; value: string };
};

function headerTokens(headers: Record<string, string>): HeaderToken[] {
    return Object.entries(headers).map(([tag, value]) => ({
        type: "Header",
        value: { tag, value },
    }));
}

async function parsePGNHeaders(headers: Record<string, string>) {
    lexPgn.mockResolvedValue({ status: "ok", data: headerTokens(headers) });
    return (await parsePGN("")).headers;
}

test("NAGs are consistent", () => {
    for (const k of Object.keys(ANNOTATION_INFO)) {
        if (k === "") continue;
        const nag = ANNOTATION_INFO[k as Annotation].nag!;
        expect(NAG_INFO.get(`$${nag}`)).toBe(k);
    }
});

test("priority comparison", () => {
    expect(hasMorePriority([0, 0], [0])).toBe(false);
    expect(hasMorePriority([0], [0, 0])).toBe(true);
    expect(hasMorePriority([0], [1])).toBe(true);
    expect(hasMorePriority([1], [0])).toBe(false);
    expect(hasMorePriority([0, 0], [0, 1])).toBe(true);
    expect(hasMorePriority([0, 1], [0, 0])).toBe(false);
    expect(hasMorePriority([0, 1], [0, 2])).toBe(true);
    expect(hasMorePriority([0, 2], [0, 1])).toBe(false);
    // A longer position1 whose shared prefix runs to the end of position2
    // compares the next entry against undefined and therefore loses.
    expect(hasMorePriority([0, 1, 2], [0, 1])).toBe(false);
    expect(hasMorePriority([1, 2, 3], [1, 2])).toBe(false);
    // Divergence right after a shared prefix is decided by that first move.
    expect(hasMorePriority([0, 3], [0, 1, 9])).toBe(false);
    expect(hasMorePriority([0, 1], [0, 3, 9])).toBe(true);
});

test("PGN headers preserve UTC time", () => {
    const pgn = headersToPGN({
        id: 1,
        fen: "",
        event: "Live Chess",
        site: "https://www.chess.com/game/live/1",
        date: "2026.09.19",
        time: "12:34:56",
        round: "-",
        white: "White",
        black: "Black",
        result: "1-0",
    });

    expect(pgn).toContain('[UTCTime "12:34:56"]');
});

test("castling destination ignores a check or mate suffix", () => {
    const white = (san: string) =>
        getMoveDestination({ san, halfMoves: 1, move: { from: 4, to: 0 } });
    const black = (san: string) =>
        getMoveDestination({ san, halfMoves: 2, move: { from: 60, to: 63 } });
    expect(white("O-O-O")).toBe(parseSquare("c1"));
    expect(white("O-O-O+")).toBe(parseSquare("c1"));
    expect(white("O-O-O#")).toBe(parseSquare("c1"));
    expect(black("O-O")).toBe(parseSquare("g8"));
    expect(black("O-O+")).toBe(parseSquare("g8"));
    expect(getMoveDestination({ san: "Nf3+", halfMoves: 1, move: { from: 6, to: 21 } })).toBe(21);
});

test("unusable PGN rating tags become unrated", async () => {
    for (const value of ["?", "??", "-", "0", "", "N/A", "unrated", "invalid", "-5", "999999"]) {
        const headers = await parsePGNHeaders({ WhiteElo: value, BlackElo: value });
        expect(headers.white_elo).toBe(0);
        expect(headers.black_elo).toBe(0);
    }
});

test("numeric PGN rating tags are trimmed and parsed", async () => {
    for (const [value, expected] of [
        ["2100", 2100],
        ["02300", 2300],
        ["+2100", 2100],
        [" 2100 ", 2100],
    ] as const) {
        const headers = await parsePGNHeaders({ WhiteElo: value, BlackElo: value });
        expect(headers.white_elo).toBe(expected);
        expect(headers.black_elo).toBe(expected);
    }
});

test("absent PGN rating tags stay unknown", async () => {
    const headers = await parsePGNHeaders({ White: "White", Black: "Black" });
    expect(headers.white_elo).toBeUndefined();
    expect(headers.black_elo).toBeUndefined();
});

test("PGN export writes ratings as integers or as the unrated dash", () => {
    const headers = (extra: Partial<GameHeaders> = {}): GameHeaders => ({
        id: 1,
        fen: "",
        event: "Live Chess",
        site: "https://www.chess.com/game/live/1",
        date: "2026.09.19",
        round: "-",
        white: "White",
        black: "Black",
        result: "1-0",
        ...extra,
    });

    const rated = headersToPGN(headers({ white_elo: 2100, black_elo: 0 }));
    expect(rated).toContain('[WhiteElo "2100"]');
    expect(rated).toContain('[BlackElo "-"]');

    // 32767 is the largest SMALLINT the database columns accept
    const maxed = headersToPGN(headers({ white_elo: 32767 }));
    expect(maxed).toContain('[WhiteElo "32767"]');

    // beyond the column the tag degrades to the unrated dash
    const overMax = headersToPGN(headers({ white_elo: 40000 }));
    expect(overMax).toContain('[WhiteElo "-"]');

    const unusable = headersToPGN(headers({ white_elo: Number.NaN, black_elo: -5 }));
    expect(unusable).toContain('[WhiteElo "-"]');
    expect(unusable).toContain('[BlackElo "-"]');

    const missing = headersToPGN(headers());
    expect(missing).not.toContain("[WhiteElo ");
    expect(missing).not.toContain("[BlackElo ");
});

const san = (value: string) => ({ type: "San" as const, value });

function tree(...moves: string[]) {
    return parsePgnTokens(moves.map(san));
}

test("makeClk formats seconds as clock time", () => {
    expect(makeClk(0)).toBe("0:00:00");
    expect(makeClk(-5)).toBe("0:00:00");
    expect(makeClk(59.1234)).toBe("0:00:59.123");
    expect(makeClk(3661.5)).toBe("1:01:01.5");
});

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

test("defaultPGN is a bare game", () => {
    expect(defaultPGN()).toBe(
        '[Event "?"]\n[Site "?"]\n[Date "????.??.??"]\n[Round "?"]\n[White "?"]\n[Black "?"]\n[Result "*"]\n\n*',
    );
});

test("headersToPGN escapes values and puts the roster first", () => {
    const pgn = headersToPGN({
        id: 0,
        fen: "",
        result: "*",
        event: "",
        site: "",
        white: "",
        black: "",
        other: { Custom: 'back\\slash and "quote"', Skipped: undefined },
        time: "12:00:00",
        start: [0, 1],
        orientation: "black",
        time_control: "600+5",
        white_time_control: "300+3",
        black_time_control: "300+3",
        eco: "B20",
        variant: "Standard",
    });

    const tags = pgn.trim().split("\n");
    expect(tags.slice(0, 8)).toEqual([
        '[Event "?"]',
        '[Site "?"]',
        '[Date "????.??.??"]',
        '[Round "?"]',
        '[White "?"]',
        '[Black "?"]',
        '[Result "*"]',
        '[Custom "back\\\\slash and \\"quote\\""]',
    ]);
    expect(pgn).toContain('[UTCTime "12:00:00"]');
    expect(pgn).toContain('[Start "[0,1]"]');
    expect(pgn).toContain('[Orientation "black"]');
    expect(pgn).toContain('[TimeControl "600+5"]');
    expect(pgn).toContain('[WhiteTimeControl "300+3"]');
    expect(pgn).toContain('[BlackTimeControl "300+3"]');
    expect(pgn).toContain('[ECO "B20"]');
    expect(pgn).toContain('[Variant "Standard"]');
    expect(pgn).not.toContain("Skipped");
    // the roster tags appear exactly once, before the custom ones
    expect(tags).toHaveLength(16);
});

const EXPORT_OPTIONS = {
    headers: null,
    glyphs: false,
    comments: false,
    variations: false,
    extraMarkups: false,
};

test("getPGN writes the main line with move numbers", () => {
    expect(getPGN(tree("e4", "e5", "Nf3").root, EXPORT_OPTIONS)).toBe("1. e4 e5 2. Nf3");
});

test("getPGN omits the body for an empty path", () => {
    expect(getPGN(tree("e4").root, { ...EXPORT_OPTIONS, path: [] })).toBe("");
});

test("getPGN writes setup and result tags with headers", () => {
    const parsed = tree("e4", "e5");
    parsed.root.fen = parsed.root.children[0].fen;

    const pgn = getPGN(parsed.root, {
        ...EXPORT_OPTIONS,
        headers: parsed.headers,
        root: true,
    });

    expect(pgn).toContain('[SetUp "1"]');
    expect(pgn).toContain(`[FEN "${parsed.root.fen}"]`);
    expect(pgn).toContain('[Result "*"]');
    expect(pgn.endsWith("*")).toBe(true);
});

test("getPGN exports variations in parentheses", () => {
    const parsed = parsePgnTokens([
        san("e4"),
        { type: "ParenOpen" },
        san("d4"),
        { type: "ParenClose" },
    ]);

    const pgn = getPGN(parsed.root, { ...EXPORT_OPTIONS, variations: true });
    expect(pgn).toContain("(1. d4");
});

test("getPGN follows the export path", () => {
    const parsed = parsePgnTokens([
        san("e4"),
        { type: "ParenOpen" },
        san("d4"),
        san("d5"),
        { type: "ParenClose" },
    ]);

    expect(getPGN(parsed.root, { ...EXPORT_OPTIONS, path: [1, 0] })).toBe("1. d4 d5");
});

test("getMoveText renders glyphs, markups, clocks and comments", () => {
    const node = tree("e4").root.children[0];
    node.annotations = ["!!"];
    node.unknownNags = [99];
    node.score = { value: { type: "cp", value: 50 }, wdl: null };
    node.depth = 20;
    node.clock = 180;
    node.elapsedTime = 5;
    node.shapes = [
        { orig: "a1", dest: undefined, brush: "red" },
        { orig: "h1", dest: "h8", brush: "blue" },
    ];
    node.comment = "nice";

    const text = getMoveText(node, { glyphs: true, comments: true, extraMarkups: true });

    expect(text).toContain("1. e4 $3 $99 ");
    expect(text).toContain("[%eval +0.50,20]");
    expect(text).toContain("[%emt 0:00:05]");
    expect(text).toContain("[%clk 0:03:00]");
    expect(text).toContain("[%csl Ra1]");
    expect(text).toContain("[%cal Bh1h8]");
    expect(text).toContain("{");
    expect(text).toContain("nice");
});

test("getMoveText renders mate evaluations and skips empty markup", () => {
    const node = tree("e4").root.children[0];
    node.score = { value: { type: "mate", value: 3 }, wdl: null };

    expect(getMoveText(node, { glyphs: false, comments: true, extraMarkups: true })).toContain(
        "[%eval #3]",
    );

    const blackToMove = parsePgnTokens(
        [san("e5")],
        "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 1",
    );
    expect(
        getMoveText(blackToMove.root.children[0], {
            glyphs: false,
            comments: true,
            extraMarkups: true,
            isFirst: true,
        }),
    ).toBe("1... e5 ");
});

test("parseKeyboardMove accepts san, uci and forgiving castling", () => {
    expect(makeUci(parseKeyboardMove("e4", INITIAL_FEN)!)).toBe("e2e4");
    expect(makeUci(parseKeyboardMove("e2e4", INITIAL_FEN)!)).toBe("e2e4");
    expect(makeUci(parseKeyboardMove("nf3", INITIAL_FEN)!)).toBe("g1f3");
    expect(makeUci(parseKeyboardMove("kf1", "8/8/8/8/8/8/8/4K2k w - - 0 1")!)).toBe("e1f1");
    const castlingFen = "r3k2r/8/8/8/8/8/8/R3K2R w KQkq - 0 1";
    // chessops encodes castling as the king moving onto its rook.
    expect(makeUci(parseKeyboardMove("0-0", castlingFen)!)).toBe("e1h1");
    expect(makeUci(parseKeyboardMove("o-o-o", castlingFen)!)).toBe("e1a1");
    // Castling typed without any hyphens normalises to the same moves.
    expect(makeUci(parseKeyboardMove("00", castlingFen)!)).toBe("e1h1");
    expect(makeUci(parseKeyboardMove("ooo", castlingFen)!)).toBe("e1a1");
    expect(parseKeyboardMove("Zz9", INITIAL_FEN)).toBeNull();
    expect(parseKeyboardMove("e4", "not a fen")).toBeNull();
});

test("getOpening collects the fens along the position", async () => {
    getOpeningFromFens.mockResolvedValue({ status: "ok", data: "Sicilian Defense" });
    const parsed = tree("e4", "e5", "Nf3");

    await expect(getOpening(parsed.root, [0, 0])).resolves.toBe("Sicilian Defense");
    expect(getOpeningFromFens).toHaveBeenCalledWith([
        parsed.root.fen,
        parsed.root.children[0].fen,
        parsed.root.children[0].children[0].fen,
    ]);
});

test("getOpening stops at a missing child and reports failures", async () => {
    getOpeningFromFens.mockResolvedValue({ status: "error", error: "boom" });
    const parsed = tree("e4");

    await expect(getOpening(parsed.root, [3, 4])).resolves.toBe("");
    expect(getOpeningFromFens).toHaveBeenCalledWith([parsed.root.fen]);
});

test("getGameStats returns zeros for an empty game", () => {
    expect(getGameStats(tree().root)).toEqual({
        whiteCPL: 0,
        blackCPL: 0,
        whiteAccuracy: 0,
        blackAccuracy: 0,
        whiteAnnotations: { "??": 0, "?": 0, "?!": 0, "!!": 0, "!": 0, "!?": 0 },
        blackAnnotations: { "??": 0, "?": 0, "?!": 0, "!!": 0, "!": 0, "!?": 0 },
    });
});

test("getGameStats counts annotations per colour", () => {
    const parsed = tree("e4", "e5", "Nf3");
    const white = parsed.root.children[0];
    const black = white.children[0];

    white.annotations = ["!!", "N"];
    black.annotations = ["??"];

    const stats = getGameStats(parsed.root);
    expect(stats.whiteAnnotations["!!"]).toBe(1);
    expect(stats.blackAnnotations["??"]).toBe(1);
});

test("getGameStats averages the centipawn losses of the main line", () => {
    const parsed = tree("e4", "e5");
    const white = parsed.root.children[0];
    const black = white.children[0];

    parsed.root.score = { value: { type: "cp", value: 20 }, wdl: null };
    white.score = { value: { type: "cp", value: 0 }, wdl: null };
    black.score = { value: { type: "cp", value: 100 }, wdl: null };

    const stats = getGameStats(parsed.root);
    expect(stats.whiteCPL).toBe(20);
    expect(stats.blackCPL).toBe(100);
    expect(stats.whiteAccuracy).toBeGreaterThan(0);
    expect(stats.blackAccuracy).toBeGreaterThan(0);
});

test("getMaterialDiff reports the material balance", () => {
    expect(getMaterialDiff(INITIAL_FEN)).toEqual({
        pieces: { p: 0, n: 0, b: 0, r: 0, q: 0 },
        whiteCaptured: { p: 0, n: 0, b: 0, r: 0, q: 0 },
        blackCaptured: { p: 0, n: 0, b: 0, r: 0, q: 0 },
        diff: 0,
    });

    const afterCaptures = getMaterialDiff(
        "rnb1kbnr/pppppppp/8/8/8/8/PPPPPPPP/RNB1KBNR w KQkq - 0 1",
    );
    expect(afterCaptures?.pieces.q).toBe(0);
    expect(afterCaptures?.diff).toBe(0);

    expect(getMaterialDiff("not a fen")).toBeNull();
});

test("getMaterialDiff scores a full material advantage", () => {
    // White keeps every piece and black only a king, so each multiplier of the
    // diff formula (1/3/3/5/9) and both captured-piece counts are exercised.
    const advantage = getMaterialDiff("4k3/8/8/8/8/8/PPPPPPPP/RNBQKBNR w - - 0 1");
    expect(advantage).toEqual({
        pieces: { p: 8, n: 2, b: 2, r: 2, q: 1 },
        whiteCaptured: { p: 8, n: 2, b: 2, r: 2, q: 1 },
        blackCaptured: { p: 0, n: 0, b: 0, r: 0, q: 0 },
        diff: 39,
    });
});

test("stripClock drops the clock fields of a fen", () => {
    expect(stripClock("8/8/8/8/8/8/8/K6k w - - 12 34 1000 0")).toBe(
        "8/8/8/8/8/8/8/K6k w - - 12 34",
    );
});

test("makeLan expands a move into long algebraic notation", () => {
    expect(makeLan({ move: { from: 27, to: 36 }, san: "dxe5" })).toBe("d4xe5");
    expect(makeLan({ move: { from: 51, to: 59, promotion: "queen" }, san: "d8=Q+" })).toBe(
        "d7-d8=Q+",
    );
    expect(makeLan({ move: { from: 4, to: 6 }, san: "O-O" })).toBe("O-O");
    // Castling with a check still returns the SAN verbatim (startsWith, not endsWith).
    expect(makeLan({ move: { from: 4, to: 6 }, san: "O-O+" })).toBe("O-O+");
    // A mate suffix is preserved; the LAN keeps the piece letter and adds "#".
    expect(makeLan({ move: { from: 51, to: 59 }, san: "Qd8#" })).toBe("Qd7-d8#");
    expect(makeLan({ move: null, san: null })).toBe("");
    expect(makeLan({ move: { role: "knight" } as never, san: "N@f3" })).toBe("N@f3");
});

test("getMoveText skips empty annotations and depth-less scores", () => {
    const node = tree("e4").root.children[0];
    node.annotations = ["", "!"];
    node.score = { value: { type: "cp", value: 20 }, wdl: null };
    node.depth = null;

    const text = getMoveText(node, { glyphs: true, comments: true, extraMarkups: true });

    expect(text).toBe("1. e4 $1 {[%eval +0.20] } ");
});

test("getMoveText renders a depth-less mate evaluation", () => {
    const node = tree("e4").root.children[0];
    node.score = { value: { type: "mate", value: -2 }, wdl: null };
    node.depth = null;

    expect(getMoveText(node, { glyphs: false, comments: true, extraMarkups: true })).toContain(
        "[%eval #-2]",
    );
});

test("getMoveText renders squares without arrows", () => {
    const node = tree("e4").root.children[0];
    node.shapes = [{ orig: "d5", dest: undefined, brush: "green" }];

    const text = getMoveText(node, { glyphs: false, comments: true, extraMarkups: true });

    expect(text).toContain("[%csl Gd5]");
    expect(text).not.toContain("[%cal");
});

test("getMoveText keeps a comment without extra markups", () => {
    const node = tree("e4").root.children[0];
    node.comment = "plain";

    const text = getMoveText(node, { glyphs: false, comments: true, extraMarkups: false });

    expect(text).toBe("1. e4 {plain} ");
});

test("parsePGN rethrows errors that are not command failures", async () => {
    lexPgn.mockRejectedValueOnce(new TypeError("boom"));

    await expect(parsePGN("1. e4")).rejects.toThrow("boom");
});

test("makeLan drops the promotion marker when there is none", () => {
    expect(makeLan({ move: { from: 27, to: 36, promotion: undefined }, san: "e5" })).toBe("d4-e5");
});

test("maps castling to the king destination for both colors", () => {
    expect(getMoveDestination({ san: "O-O", halfMoves: 1, move: { from: 4, to: 7 } })).toBe(6);
    expect(getMoveDestination({ san: "O-O", halfMoves: 2, move: { from: 60, to: 63 } })).toBe(62);
    expect(getMoveDestination({ san: "O-O-O+", halfMoves: 1, move: { from: 4, to: 0 } })).toBe(2);
    expect(getMoveDestination({ san: "O-O-O#", halfMoves: 2, move: { from: 60, to: 56 } })).toBe(
        58,
    );
    expect(getMoveDestination({ san: "e4", halfMoves: 1, move: null })).toBeUndefined();
    expect(getMoveDestination({ san: "O-O", halfMoves: 2, move: null })).toBe(parseSquare("g8"));
    expect(getMoveDestination({ san: "O-O-O", halfMoves: 3, move: null })).toBe(parseSquare("c1"));
});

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

test("getMoveText renders starting comments before the move", () => {
    const node = tree("e4").root.children[0];
    node.startingComments = ["intro", "second"];
    node.comment = "after";

    const text = getMoveText(node, { glyphs: false, comments: true, extraMarkups: true });

    expect(text).toContain("{intro} {second} 1. e4");
    expect(text).toContain("{after}");
});

test("getMoveText hides glyphs and nags when glyphs are off", () => {
    const node = tree("e4").root.children[0];
    node.annotations = ["!!"];
    node.unknownNags = [99];

    expect(getMoveText(node, { glyphs: false, comments: false, extraMarkups: false })).toBe(
        "1. e4 ",
    );
});

test("getMoveText hides evaluations without extra markups", () => {
    const node = tree("e4").root.children[0];
    node.score = { value: { type: "cp", value: 50 }, wdl: null };
    node.depth = 20;
    node.clock = 180;

    expect(getMoveText(node, { glyphs: false, comments: true, extraMarkups: false })).toBe(
        "1. e4 ",
    );
});

test("getMoveText renders the depth of a mate evaluation", () => {
    const node = tree("e4").root.children[0];
    node.score = { value: { type: "mate", value: 3 }, wdl: null };
    node.depth = 12;

    expect(getMoveText(node, { glyphs: false, comments: true, extraMarkups: true })).toContain(
        "[%eval #3,12]",
    );
});

test("getMoveText hides shapes without extra markups", () => {
    const node = tree("e4").root.children[0];
    node.shapes = [
        { orig: "a1", dest: undefined, brush: "red" },
        { orig: "h1", dest: "h8", brush: "blue" },
    ];

    expect(getMoveText(node, { glyphs: false, comments: true, extraMarkups: false })).toBe(
        "1. e4 ",
    );
});

test("getMoveText joins multiple shapes of a kind", () => {
    const node = tree("e4").root.children[0];
    node.shapes = [
        { orig: "a1", dest: undefined, brush: "red" },
        { orig: "b1", dest: undefined, brush: "red" },
        { orig: "h1", dest: "h8", brush: "blue" },
        { orig: "g1", dest: "g8", brush: "blue" },
    ];

    const text = getMoveText(node, { glyphs: false, comments: true, extraMarkups: true });

    expect(text).toContain("[%csl Ra1,Rb1]");
    expect(text).toContain("[%cal Bh1h8,Bg1g8]");
});

test("getMoveText hides the comment when comments are off", () => {
    const node = tree("e4").root.children[0];
    node.comment = "hidden";
    node.score = { value: { type: "cp", value: 50 }, wdl: null };

    const text = getMoveText(node, { glyphs: false, comments: false, extraMarkups: true });

    expect(text).toContain("[%eval +0.50]");
    expect(text).not.toContain("hidden");
});

test("getMoveDestination strips a doubled check-mate suffix", () => {
    expect(getMoveDestination({ san: "O-O+#", halfMoves: 1, move: { from: 4, to: 0 } })).toBe(
        parseSquare("g1"),
    );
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

test("getPGN defaults to the root for setup, blank line and result", () => {
    const parsed = tree("e4", "e5");
    parsed.root.fen = parsed.root.children[0].fen;

    const pgn = getPGN(parsed.root, { ...EXPORT_OPTIONS, headers: parsed.headers });

    expect(pgn).toContain('[SetUp "1"]');
    expect(pgn).toContain("\n\n1. e4");
    expect(pgn.endsWith("*")).toBe(true);
});

test("getPGN renders the root comment only at the root", () => {
    const parsed = tree("e4");
    parsed.root.comment = "root note";

    expect(getPGN(parsed.root, { ...EXPORT_OPTIONS, comments: true })).toContain("{root note}");
    expect(getPGN(parsed.root, { ...EXPORT_OPTIONS, comments: true, root: false })).not.toContain(
        "{root note}",
    );

    // a null comment is absent, not the string "null" (the type forbids it,
    // but the lexer path can produce one)
    parsed.root.comment = null as unknown as string;
    expect(getPGN(parsed.root, { ...EXPORT_OPTIONS, comments: true })).not.toContain("{null}");
});

test("getPGN exports variations with glyphs and black move numbers", () => {
    const parsed = parsePgnTokens([
        san("e4"),
        san("e5"),
        { type: "ParenOpen" },
        san("c5"),
        { type: "ParenClose" },
    ]);
    const variation = parsed.root.children[0].children[1];
    variation.annotations = ["!!"];

    const pgn = getPGN(parsed.root, { ...EXPORT_OPTIONS, variations: true, glyphs: true });

    expect(pgn).toContain("(1... c5 $3");
});

test("getPGN omits variations when following an export path", () => {
    const parsed = parsePgnTokens([
        san("e4"),
        { type: "ParenOpen" },
        san("d4"),
        san("d5"),
        { type: "ParenClose" },
    ]);

    expect(getPGN(parsed.root, { ...EXPORT_OPTIONS, variations: true, path: [1, 0] })).toBe(
        "1. d4 d5",
    );
});

test("parseKeyboardMove anchors the castling normaliser", () => {
    const castlingFen = "r3k2r/8/8/8/8/8/8/R3K2R w KQkq - 0 1";
    // A stray leading space or trailing check defeats the anchored patterns.
    expect(parseKeyboardMove(" 0-0", castlingFen)).toBeNull();
    expect(parseKeyboardMove("0-0+", castlingFen)).toBeNull();
    expect(parseKeyboardMove(" 0-0-0", castlingFen)).toBeNull();
    expect(parseKeyboardMove("0-0-0+", castlingFen)).toBeNull();
});

test("parseKeyboardMove keeps a directly parsed pawn move", () => {
    // cleanSan would uppercase the leading "b" of "b4" into "B4" and lose it.
    expect(makeUci(parseKeyboardMove("b4", INITIAL_FEN)!)).toBe("b2b4");
});

test("getOpening over-reads a child index past the last child", async () => {
    getOpeningFromFens.mockResolvedValue({ status: "error", error: "boom" });
    const parsed = tree("e4", "e5");

    // Position [0, 1]: the second index is past e4's only child (e5).
    await expect(getOpening(parsed.root, [0, 1])).resolves.toBe("");
    expect(getOpeningFromFens).toHaveBeenCalledWith([parsed.root.fen, parsed.root.children[0].fen]);
});

test("parsePGN maps command failures to an error result", async () => {
    lexPgn.mockRejectedValueOnce(new CommandError("db gone"));

    const err = await parsePGN("1. e4").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    // unwrap rethrows a plain Error, not the CommandError itself
    expect((err as Error).name).toBe("Error");
});

test("getGameStats counts only basic annotations", () => {
    const parsed = tree("e4", "e5", "Nf3");
    const white = parsed.root.children[0];
    white.annotations = ["!!", "N"];

    const stats = getGameStats(parsed.root);
    expect(stats.whiteAnnotations).toEqual({
        "??": 0,
        "?": 0,
        "?!": 0,
        "!!": 1,
        "!": 0,
        "!?": 0,
    });
});

test("getMaterialDiff counts the pieces each side lost", () => {
    const afterCaptures = getMaterialDiff(
        "rnb1kbnr/pppppppp/8/8/8/8/PPPPPPPP/RNB1KBNR w KQkq - 0 1",
    );
    expect(afterCaptures?.blackCaptured).toEqual({ p: 0, n: 0, b: 0, r: 0, q: 1 });
});

test("makeLan falls back to the san for a moveless node", () => {
    expect(makeLan({ move: null, san: "e4" })).toBe("e4");
});

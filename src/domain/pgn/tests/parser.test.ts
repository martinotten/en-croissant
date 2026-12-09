import { INITIAL_FEN } from "chessops/fen";
import { describe, expect, it } from "vitest";
import { innerParsePgn, parsePgnTokens } from "../parser";
import type { PgnToken } from "../types";

const header = (tag: string, value: string): PgnToken => ({
    type: "Header",
    value: { tag, value },
});
const san = (value: string): PgnToken => ({ type: "San", value });
const comment = (value: string): PgnToken => ({ type: "Comment", value });
const nag = (value: string): PgnToken => ({ type: "Nag", value });
const outcome = (value: string): PgnToken => ({ type: "Outcome", value });
const open = (): PgnToken => ({ type: "ParenOpen" });
const close = (): PgnToken => ({ type: "ParenClose" });

const STANDARD_HEADERS = [
    header("White", "Alice"),
    header("Black", "Bob"),
    header("Result", "1-0"),
    header("WhiteElo", "1800"),
    header("BlackElo", "+1501"),
    header("Date", "2024.01.02"),
    header("UTCTime", "12:00:00"),
    header("Site", "Somewhere"),
    header("Event", "Test event"),
    header("Round", "3"),
    header("Orientation", "black"),
    header("Start", "[0,1]"),
    header("TimeControl", "600+5"),
    header("Variant", "Standard"),
    header("CustomTag", "custom value"),
];

describe("parsePgnTokens headers", () => {
    it("falls back to defaults without headers", () => {
        const tree = parsePgnTokens([]);

        expect(tree.headers).toMatchObject({
            id: 0,
            fen: INITIAL_FEN,
            result: "*",
            black: "?",
            white: "?",
            round: "?",
            date: "",
            site: "",
            event: "",
            start: [],
            orientation: "white",
        });
        expect(tree.headers.black_elo).toBeUndefined();
        expect(tree.headers.white_elo).toBeUndefined();
        expect(tree.position).toEqual([]);
    });

    it("reads the known headers and keeps unknown tags", () => {
        const tree = parsePgnTokens(STANDARD_HEADERS);

        expect(tree.headers).toMatchObject({
            result: "1-0",
            white: "Alice",
            black: "Bob",
            white_elo: 1800,
            black_elo: 1501,
            date: "2024.01.02",
            time: "12:00:00",
            site: "Somewhere",
            event: "Test event",
            round: "3",
            orientation: "black",
            start: [0, 1],
            time_control: "600+5",
            variant: "Standard",
            other: { CustomTag: "custom value" },
        });
        expect(tree.position).toEqual([0, 1]);
    });

    it("normalizes invalid results and orientations", () => {
        const tree = parsePgnTokens([header("Result", "draw"), header("Orientation", "sideways")]);

        expect(tree.headers.result).toBe("*");
        expect(tree.headers.orientation).toBe("white");
    });

    it("normalizes empty results and orientations", () => {
        const tree = parsePgnTokens([header("Result", ""), header("Orientation", "")]);

        expect(tree.headers.result).toBe("*");
        expect(tree.headers.orientation).toBe("white");
    });

    it("keeps the outcome result when another token follows it", () => {
        expect(parsePgnTokens([outcome("1-0"), comment("gg")]).headers.result).toBe("1-0");
    });

    it("treats a null Start tag as no position", () => {
        expect(parsePgnTokens([header("Start", "null")]).position).toEqual([]);
    });

    it.each([
        ["", 0],
        ["abc", 0],
        ["0", 0],
        ["-5", 0],
        ["32767", 32767],
        ["32768", 0],
        ["  2000 ", 2000],
        ["1800.5", 0],
    ])("parses the rating %o as %i", (raw, expected) => {
        expect(parsePgnTokens([header("WhiteElo", raw)]).headers.white_elo).toBe(expected);
    });

    it.each(["*", "1-0", "0-1", "1/2-1/2"])("accepts the %s result", (result) => {
        expect(parsePgnTokens([header("Result", result)]).headers.result).toBe(result);
    });

    it("takes the result from an Outcome token rather than a header", () => {
        expect(parsePgnTokens([outcome("1-0")]).headers.result).toBe("1-0");
    });
});

describe("parsePgnTokens moves", () => {
    it("builds the main line from san tokens", () => {
        const tree = parsePgnTokens([san("e4"), san("e5"), san("Nf3")]);

        const line = tree.root.children;
        expect(line).toHaveLength(1);
        expect(line[0].san).toBe("e4");
        expect(line[0].halfMoves).toBe(1);
        expect(line[0].children[0].san).toBe("e5");
        expect(line[0].children[0].children[0].san).toBe("Nf3");
        expect(line[0].children[0].children[0].children).toEqual([]);
    });

    it("uses the full move number and side to move for the half move count", () => {
        const tree = parsePgnTokens(
            [header("FEN", "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 1"), san("e5")],
            "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 4 1",
        );

        expect(tree.root.halfMoves).toBe(1);
        expect(tree.root.children[0].halfMoves).toBe(2);
        expect(tree.root.children[0].san).toBe("e5");
    });

    it("accepts uci notation and normalizes it to san", () => {
        const tree = parsePgnTokens([san("e2e4")]);

        expect(tree.root.children[0].san).toBe("e4");
    });

    it("skips tokens that are neither san nor uci", () => {
        const tree = parsePgnTokens([san("Zz9"), san("e4")]);

        expect(tree.root.children).toHaveLength(1);
        expect(tree.root.children[0].san).toBe("e4");
    });

    it("skips a uci token that parses but is illegal", () => {
        // h1h5 parses as a rook move but the h2 pawn blocks it; the San branch
        // must skip it instead of creating a node.
        const tree = parsePgnTokens([san("h1h5"), san("e4")]);

        expect(tree.root.children.map((child) => child.san)).toEqual(["e4"]);
    });

    it("stops at the outcome token", () => {
        const tree = parsePgnTokens([san("e4"), outcome("*"), san("e5")]);

        expect(tree.root.children).toHaveLength(1);
        expect(tree.root.children[0].children).toEqual([]);
    });

    it("lets an explicit initial fen override the header fen", () => {
        const tree = parsePgnTokens(
            [header("FEN", "8/8/8/4k3/8/8/8/4K3 w - - 0 1"), san("Kd2")],
            "8/8/8/4k3/8/8/8/4K3 w - - 0 1",
        );

        expect(tree.root.fen).toBe("8/8/8/4k3/8/8/8/4K3 w - - 0 1");
        expect(tree.root.children[0].san).toBe("Kd2");
    });

    it("trims surrounding whitespace from an explicit fen", () => {
        const tree = parsePgnTokens([header("FEN", INITIAL_FEN)], `  ${INITIAL_FEN}  `);

        expect(tree.root.fen).toBe(INITIAL_FEN);
    });

    it("trims surrounding whitespace from the header fen", () => {
        const tree = parsePgnTokens([header("FEN", `  ${INITIAL_FEN}  `)]);

        expect(tree.root.fen).toBe(INITIAL_FEN);
    });

    it("falls back to uci when the san parser rejects the token", () => {
        const tree = parsePgnTokens([san("g1f3")]);

        expect(tree.root.children).toHaveLength(1);
        expect(tree.root.children[0].san).toBe("Nf3");
    });
});

describe("innerParsePgn comments", () => {
    it("collects plain comments and joins them", () => {
        const tree = innerParsePgn([comment("first"), comment("second")]);

        expect(tree.root.comment).toBe("first\nsecond");
    });

    it("parses a pawn evaluation", () => {
        const tree = innerParsePgn([comment("[%eval 0.5]")]);

        expect(tree.root.score).toEqual({ value: { type: "cp", value: 50 }, wdl: null });
        expect(tree.root.depth).toBeNull();
    });

    it("parses an evaluation with depth", () => {
        const tree = innerParsePgn([comment("[%eval -1.25,18]")]);

        expect(tree.root.score).toEqual({ value: { type: "cp", value: -125 }, wdl: null });
        expect(tree.root.depth).toBe(18);
    });

    it("parses a mate evaluation", () => {
        const tree = innerParsePgn([comment("[%eval #3]")]);

        expect(tree.root.score).toEqual({ value: { type: "mate", value: 3 }, wdl: null });
    });

    it("parses circles and arrows as shapes", () => {
        const tree = innerParsePgn([comment("[%csl Ra1,Gb2] [%cal Rh1h8]")]);

        expect(tree.root.shapes).toContainEqual({ orig: "a1", dest: undefined, brush: "red" });
        expect(tree.root.shapes).toContainEqual({ orig: "b2", dest: undefined, brush: "green" });
        expect(tree.root.shapes).toContainEqual({ orig: "h1", dest: "h8", brush: "red" });
    });

    it("parses clock and elapsed time annotations", () => {
        const tree = innerParsePgn([comment("[%clk 0:03:00] [%emt 0:00:05]")]);

        expect(tree.root.clock).toBe(180);
        expect(tree.root.elapsedTime).toBe(5);
    });
});

describe("innerParsePgn variations", () => {
    it("attaches a variation as a sibling of the previous move", () => {
        const tree = innerParsePgn([san("e4"), open(), san("d4"), close()]);

        const children = tree.root.children;
        expect(children.map((child) => child.san)).toEqual(["e4", "d4"]);
        expect(children[1].children).toEqual([]);
    });

    it("numbers a variation before the first move from the root", () => {
        const tree = innerParsePgn([open(), san("d4"), close(), san("e4")]);

        // The leading variation attaches at index 0, ahead of the main line
        // (the parser.ts:136 quirk); as a root child its first move is
        // halfMoves 1 — the old root.halfMoves - 1 formula gave 0.
        expect(tree.root.children.find((child) => child.san === "d4")!.halfMoves).toBe(1);
    });

    it("keeps a nested variation attached to the last move of the outer one", () => {
        const tree = innerParsePgn([
            san("e4"),
            open(),
            san("d4"),
            san("c5"),
            open(),
            san("e5"),
            close(),
            close(),
        ]);

        const [main, variation] = tree.root.children;
        expect(variation.san).toBe("d4");
        expect(variation.children.map((child) => child.san)).toEqual(["c5", "e5"]);
        expect(main.children).toEqual([]);
    });

    it("records comments that precede the first move of a variation", () => {
        const tree = innerParsePgn([san("e4"), open(), comment("nice try"), san("d4"), close()]);

        expect(tree.root.children[1].startingComments).toEqual(["nice try"]);
    });

    it("ignores an empty variation", () => {
        const tree = innerParsePgn([san("e4"), open(), close()]);

        expect(tree.root.children).toHaveLength(1);
    });

    it("resumes the main line after a closed variation", () => {
        const tree = innerParsePgn([san("e4"), open(), san("d4"), close(), san("Nf6")]);

        expect(tree.root.children.map((child) => child.san)).toEqual(["e4", "d4"]);
        // the move that follows the variation belongs to the move before it
        expect(tree.root.children[0].children.map((child) => child.san)).toEqual(["Nf6"]);
        expect(tree.root.children[1].children).toEqual([]);
    });

    it("keeps counting nested variations when the main line continues", () => {
        const tree = innerParsePgn([
            san("e4"),
            open(),
            san("d4"),
            san("c5"),
            open(),
            san("e5"),
            close(),
            san("d5"),
            close(),
            san("Nf6"),
        ]);

        expect(tree.root.children.map((child) => child.san)).toEqual(["e4", "d4"]);
        expect(tree.root.children[1].children.map((child) => child.san)).toEqual(["c5", "e5"]);
        // d5 belongs to c5, inside the variation, not to the move before it
        expect(tree.root.children[1].children[0].children.map((child) => child.san)).toEqual([
            "d5",
        ]);
        expect(tree.root.children[0].children.map((child) => child.san)).toEqual(["Nf6"]);
    });

    it("tolerates a variation that is never closed", () => {
        const tree = innerParsePgn([san("e4"), open(), san("d4")]);

        expect(tree.root.children.map((child) => child.san)).toEqual(["e4", "d4"]);
    });

    it("records only what precedes the first move of a variation", () => {
        const trailing = innerParsePgn([
            san("e4"),
            open(),
            san("d4"),
            comment("late"),
            san("c5"),
            close(),
        ]);
        expect(trailing.root.children[1].startingComments).toEqual([]);

        const withNag = innerParsePgn([
            san("e4"),
            open(),
            nag("$1"),
            comment("nice"),
            san("d4"),
            close(),
        ]);
        expect(withNag.root.children[1].startingComments).toEqual(["nice"]);
    });
});

describe("innerParsePgn annotations", () => {
    it("collects the annotation of a known nag", () => {
        const tree = innerParsePgn([san("e4"), nag("$3")]);

        expect(tree.root.children[0].annotations).toEqual(["!!"]);
    });

    it("keeps unknown nags as numbers", () => {
        const tree = innerParsePgn([san("e4"), nag("$99")]);

        expect(tree.root.children[0].unknownNags).toEqual([99]);
        expect(tree.root.children[0].annotations).toEqual([]);
    });

    it("sorts annotations by their nag value", () => {
        const tree = innerParsePgn([san("e4"), nag("$18"), nag("$1")]);

        expect(tree.root.children[0].annotations).toEqual(["!", "+-"]);
    });
});

describe("innerParsePgn", () => {
    it("uses the provided half move offset", () => {
        const tree = innerParsePgn([san("e4"), san("e5")], INITIAL_FEN, 10);

        expect(tree.root.halfMoves).toBe(10);
        expect(tree.root.children[0].halfMoves).toBe(11);
    });

    it("derives the half move count from a fen that starts on a later move", () => {
        const tree = innerParsePgn(
            [san("e4")],
            "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 3",
        );

        // (fullmoves - 1) * 2 + (turn === "black" ? 1 : 0) === (3 - 1) * 2 === 4
        expect(tree.root.halfMoves).toBe(4);
    });

    it("returns a fresh tree even without tokens", () => {
        const tree = innerParsePgn([]);

        expect(tree.root.children).toEqual([]);
        expect(tree.root.fen).toBe(INITIAL_FEN);
        expect(tree.headers.white).toBe("");
    });

    it("skips moves when the root fen has no readable position", () => {
        // a fen without kings parses but cannot become a position
        const tree = innerParsePgn([san("e4")], "8/8/8/8/8/8/8/8 w - - 0 1");

        expect(tree.root.children).toEqual([]);
    });
});

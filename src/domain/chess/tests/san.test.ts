import { Chess, parseSquare, parseUci } from "chessops";
import { parseFen } from "chessops/fen";
import { describe, expect, it, test } from "vitest";
import { positionFromFen } from "../position";
import { parseSanOrUci } from "../san";

const START = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

function position(fen: string) {
    return Chess.fromSetup(parseFen(fen).unwrap()).unwrap();
}

test("parses a uci move when the text is not san", () => {
    const pos = positionFromFen(START)[0]!;

    expect(parseSanOrUci(pos, "Nf3")).toEqual(parseUci("g1f3"));
    expect(parseSanOrUci(pos, "zzz")).toBeNull();

    // e4 is occupied, so e2e4 is not a legal SAN move; the UCI fallback must kick in
    const blocked = positionFromFen(
        "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 1",
    )[0]!;
    expect(parseSanOrUci(blocked, "e2e4")).toEqual(parseUci("e2e4"));
});

describe("parseSanOrUci", () => {
    const pos = position(START);

    it("parses standard algebraic notation", () => {
        expect(parseSanOrUci(pos, "e4")).toEqual({
            from: parseSquare("e2"),
            to: parseSquare("e4"),
        });
        expect(parseSanOrUci(pos, "Nf3")?.to).toBe(parseSquare("f3"));
    });

    it("falls back to uci notation", () => {
        expect(parseSanOrUci(pos, "e2e4")).toEqual(parseUci("e2e4"));
    });

    it("returns null when neither notation matches", () => {
        expect(parseSanOrUci(pos, "not a move")).toBeNull();
        expect(parseSanOrUci(pos, "")).toBeNull();
    });
});

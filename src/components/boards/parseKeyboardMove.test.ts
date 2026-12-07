import { makeUci } from "chessops";
import { INITIAL_FEN } from "chessops/fen";
import { expect, test } from "vitest";
import { parseKeyboardMove } from "./parseKeyboardMove";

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

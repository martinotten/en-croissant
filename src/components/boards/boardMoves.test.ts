import { Chess, parseSquare, type SquareName } from "chessops";
import { parseFen } from "chessops/fen";
import { describe, expect, it, test } from "vitest";
import { forceEnPassant, getMoveDestination } from "./boardMoves";

const START = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

function position(fen: string): Chess {
    return Chess.fromSetup(parseFen(fen).unwrap()).unwrap();
}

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

test("getMoveDestination strips a doubled check-mate suffix", () => {
    expect(getMoveDestination({ san: "O-O+#", halfMoves: 1, move: { from: 4, to: 0 } })).toBe(
        parseSquare("g1"),
    );
});

describe("forceEnPassant", () => {
    function dests(entries: [SquareName, SquareName[]][]) {
        return new Map<SquareName, SquareName[]>(entries);
    }

    it("leaves destinations untouched without an en passant square", () => {
        const given = dests([
            ["a2", ["a3", "a4"]],
            ["b2", ["b3"]],
        ]);
        const result = forceEnPassant(given, position(START));
        expect(result).toBe(given);
        // the early return must keep every entry, not just the same map object
        expect([...result.entries()]).toEqual([
            ["a2", ["a3", "a4"]],
            ["b2", ["b3"]],
        ]);
    });

    it("keeps only the capturing move and restricts it to the en passant square", () => {
        const pos = position("8/8/8/3pP3/8/8/8/4K2k w - d6 0 2");
        const given = dests([
            ["e5", ["d6", "e6"]],
            ["e1", ["d1", "f1"]],
        ]);

        const result = forceEnPassant(given, pos);

        expect([...result.entries()]).toEqual([["e5", ["d6"]]]);
        expect(result).toBe(given);
    });

    it("removes every move when none of them captures en passant", () => {
        const pos = position("8/8/8/3pP3/8/8/8/4K2k w - d6 0 2");
        const given = dests([["e1", ["d1"]]]);

        expect([...forceEnPassant(given, pos).entries()]).toEqual([]);
    });
});

import { Chess, IllegalSetup, parseSquare } from "chessops";
import { describe, expect, it, test } from "vitest";
import { positionFromFen, sideToMoveFromFen, stripClock } from "../position";

const START = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

describe("positionFromFen", () => {
    it("returns the position for a legal fen", () => {
        const [position, error] = positionFromFen(START);

        expect(error).toBeNull();
        expect(position).toBeInstanceOf(Chess);
        expect(position?.turn).toBe("white");
    });

    it("keeps the side to move and castling rights of the fen", () => {
        const [position] = positionFromFen("r3k2r/8/8/8/8/8/8/R3K2R b Kq - 0 1");

        expect(position?.turn).toBe("black");
        expect(position?.castles.castlingRights.has(parseSquare("h1")!)).toBe(true);
        expect(position?.castles.castlingRights.has(parseSquare("a1")!)).toBe(false);
        expect(position?.castles.castlingRights.has(parseSquare("h8")!)).toBe(false);
        expect(position?.castles.castlingRights.has(parseSquare("a8")!)).toBe(true);
    });

    it("reports a malformed fen", () => {
        const [position, error] = positionFromFen("not a fen");

        expect(position).toBeNull();
        expect(error).not.toBeNull();
    });

    it("reports a fen with an illegal setup", () => {
        const [position, error] = positionFromFen("4P3/8/8/8/8/8/8/4K2k w - - 0 1");

        expect(position).toBeNull();
        expect(error?.message).toBe(IllegalSetup.PawnsOnBackrank);
    });

    it("reports an empty board", () => {
        const [, error] = positionFromFen("8/8/8/8/8/8/8/8 w - - 0 1");

        expect(error?.message).toBe(IllegalSetup.Empty);
    });

    it("reports a fen whose board is fine but whose turn is invalid", () => {
        const [, error] = positionFromFen(`${START.split(" ")[0]} x - - 0 1`);

        expect(error).not.toBeNull();
    });
});

test("stripClock drops the clock fields of a fen", () => {
    expect(stripClock("8/8/8/8/8/8/8/K6k w - - 12 34 1000 0")).toBe(
        "8/8/8/8/8/8/8/K6k w - - 12 34",
    );
});

describe("sideToMoveFromFen", () => {
    it("reads the side to move of the fen", () => {
        expect(sideToMoveFromFen(START)).toBe("white");
        expect(sideToMoveFromFen("r3k2r/8/8/8/8/8/8/R3K2R b Kq - 0 1")).toBe("black");
    });

    it("is null for a fen whose position does not parse", () => {
        expect(sideToMoveFromFen("not a fen")).toBeNull();
        expect(sideToMoveFromFen("4P3/8/8/8/8/8/8/4K2k w - - 0 1")).toBeNull();
    });
});

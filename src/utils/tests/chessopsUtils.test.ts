import {
    Chess,
    IllegalSetup,
    parseSquare,
    parseUci,
    type PositionError,
    type SquareName,
} from "chessops";
import { InvalidFen, parseFen } from "chessops/fen";
import { describe, expect, it } from "vitest";
import {
    chessopsError,
    forceEnPassant,
    getCastlingSquare,
    getPiecesCount,
    hasCaptures,
    isOp1,
    parseSanOrUci,
    squareToCoordinates,
    swapMove,
} from "../chessops";

const START = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
const KINGS_ONLY = "8/8/8/4k3/8/8/8/4K3 w - - 0 1";
const PAWNS_FACING = "4k2r/4p3/8/8/8/8/4P3/R3K2R w - - 0 1";
const KING_AND_PAWN = "4k3/4p3/8/8/8/8/8/4K3 w - - 0 1";
const AFTER_D5 = "rnbqkbnr/ppp1pppp/8/3p4/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2";

function position(fen: string): Chess {
    return Chess.fromSetup(parseFen(fen).unwrap()).unwrap();
}

describe("swapMove", () => {
    it("gives the turn to the other side", () => {
        expect(swapMove(START).split(" ")[1]).toBe("b");
        expect(swapMove(`${START}`.replace(" w ", " b ")).split(" ")[1]).toBe("w");
    });

    it("sets an explicit side to move", () => {
        expect(swapMove(START, "black").split(" ")[1]).toBe("b");
        expect(swapMove(`${START}`.replace(" w ", " b "), "white").split(" ")[1]).toBe("w");
    });
});

describe("squareToCoordinates", () => {
    it("maps squares to one-based coordinates from white", () => {
        expect(squareToCoordinates(parseSquare("a1")!, "white")).toEqual({ file: 1, rank: 1 });
        expect(squareToCoordinates(parseSquare("e4")!, "white")).toEqual({ file: 5, rank: 4 });
        expect(squareToCoordinates(parseSquare("h8")!, "white")).toEqual({ file: 8, rank: 8 });
    });

    it("mirrors the coordinates from black", () => {
        expect(squareToCoordinates(parseSquare("a1")!, "black")).toEqual({ file: 8, rank: 8 });
        expect(squareToCoordinates(parseSquare("e4")!, "black")).toEqual({ file: 4, rank: 5 });
        expect(squareToCoordinates(parseSquare("h8")!, "black")).toEqual({ file: 1, rank: 1 });
    });
});

describe("chessopsError", () => {
    const positionError = (message: string) => ({ message }) as PositionError;

    it.each([
        [IllegalSetup.Empty, "Errors.EmptyBoard"],
        [IllegalSetup.Kings, "Errors.InvalidKings"],
        [IllegalSetup.OppositeCheck, "Errors.OppositeCheck"],
        [IllegalSetup.PawnsOnBackrank, "Errors.PawnsOnBackrank"],
        [InvalidFen.Board, "Errors.InvalidBoard"],
        [InvalidFen.Castling, "Errors.InvalidCastlingRights"],
        [InvalidFen.EpSquare, "Errors.InvalidEpSquare"],
        [InvalidFen.Fen, "Errors.InvalidFen"],
        [InvalidFen.Fullmoves, "Errors.InvalidFullmoves"],
        [InvalidFen.Halfmoves, "Errors.InvalidHalfmoves"],
        [InvalidFen.Pockets, "Errors.InvalidPockets"],
        [InvalidFen.RemainingChecks, "Errors.InvalidRemainingChecks"],
        [InvalidFen.Turn, "Errors.InvalidTurn"],
    ])("maps %s to %s", (message, translationKey) => {
        expect(chessopsError(positionError(message))).toBe(translationKey);
    });

    it("maps unknown errors to Errors.Unknown", () => {
        expect(chessopsError(positionError("Something else"))).toBe("Errors.Unknown");
    });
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

describe("getPiecesCount", () => {
    it("counts every piece on the board", () => {
        expect(getPiecesCount(position(START))).toBe(32);
        expect(getPiecesCount(position(KINGS_ONLY))).toBe(2);
        expect(getPiecesCount(position(PAWNS_FACING))).toBe(7);
    });
});

describe("hasCaptures", () => {
    it("detects a position without captures", () => {
        expect(hasCaptures(position(START))).toBe(false);
        expect(hasCaptures(position(KINGS_ONLY))).toBe(false);
    });

    it("detects a position with captures", () => {
        expect(hasCaptures(position(AFTER_D5))).toBe(true);
    });
});

describe("isOp1", () => {
    it("is true when both sides have pawns facing each other", () => {
        expect(isOp1(position(START))).toBe(true);
        expect(isOp1(position(PAWNS_FACING))).toBe(true);
    });

    it("is false when a side only has a king and at most one pawn", () => {
        expect(isOp1(position(KING_AND_PAWN))).toBe(false);
    });

    it("is false when there are no pawns", () => {
        expect(isOp1(position(KINGS_ONLY))).toBe(false);
    });

    it("is false when the pawns never face each other", () => {
        expect(isOp1(position("r3k3/7p/8/8/8/8/P7/R3K2R w - - 0 1"))).toBe(false);
    });

    it("only excludes a side that is nothing but a king and pawns", () => {
        // White is a king and eight pawns, black a king and two pawns: both
        // counts exceed the guard, so the facing pawns decide and the answer
        // stays true. Relaxing either guard to `||`, `>` or an always-true
        // test would drop the position.
        const busySides = position("4k3/8/2pp4/8/8/8/PPPPPPPP/4K3 w - - 0 1");
        expect(isOp1(busySides)).toBe(true);

        // A lone king and pawn on white fires the white guard even though the
        // black pawn stands on the white pawn's file, three ranks ahead.
        const whiteKingPawn = position("4k3/2n5/4p3/8/8/8/4P3/4K3 w - - 0 1");
        expect(isOp1(whiteKingPawn)).toBe(false);

        // The mirror image for black, with a white knight keeping white itself
        // out of the guard.
        const blackKingPawn = position("4k3/8/3p4/8/8/8/PPPPPPPP/4K2N w - - 0 1");
        expect(isOp1(blackKingPawn)).toBe(false);
    });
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

describe("getCastlingSquare", () => {
    const setup = parseFen("r3k2r/8/8/8/8/8/8/R3K2R w KQkq - 0 1").unwrap();

    it("finds the rook of the requested side", () => {
        expect(getCastlingSquare(setup, "w", "k")).toBe(parseSquare("h1"));
        expect(getCastlingSquare(setup, "w", "q")).toBe(parseSquare("a1"));
        expect(getCastlingSquare(setup, "b", "k")).toBe(parseSquare("h8"));
        expect(getCastlingSquare(setup, "b", "q")).toBe(parseSquare("a8"));
    });

    it("returns nothing without a king", () => {
        expect(getCastlingSquare(parseFen(KINGS_ONLY).unwrap(), "w", "k")).toBeUndefined();
    });

    it("returns nothing without a rook on either side", () => {
        const kingOnly = parseFen("8/8/8/8/8/8/8/3K4 w - - 0 1").unwrap();
        expect(getCastlingSquare(kingOnly, "w", "k")).toBeUndefined();
        expect(getCastlingSquare(kingOnly, "w", "q")).toBeUndefined();
    });

    it("finds a rook that is not on the back rank", () => {
        const rooks = parseFen("r3k3/8/8/8/8/8/8/4K3 b - - 0 1").unwrap();
        expect(getCastlingSquare(rooks, "b", "q")).toBe(parseSquare("a8"));
        expect(getCastlingSquare(rooks, "b", "k")).toBeUndefined();
    });

    it("does not offer the other side's rook when the asked side has none", () => {
        // a1 is empty and only the h1 rook is left
        const setup = parseFen("rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/1NBQKBNR w KQkq - 0 1").unwrap();
        expect(getCastlingSquare(setup, "w", "q")).toBeUndefined();
        expect(getCastlingSquare(setup, "w", "k")).toBe(parseSquare("h1"));
    });
});

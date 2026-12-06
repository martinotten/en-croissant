import { parseSquare, parseUci } from "chessops";
import { parseFen } from "chessops/fen";
import { expect, test } from "vitest";
import { getCastlingSquare, isOp1, parseSanOrUci, positionFromFen, swapMove } from "../chessops";

test("should get the correct castling square in the starting position", () => {
    const setup = parseFen("rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1").unwrap();
    expect(getCastlingSquare(setup, "w", "k")).toBe(parseSquare("h1"));
    expect(getCastlingSquare(setup, "w", "q")).toBe(parseSquare("a1"));
    expect(getCastlingSquare(setup, "b", "k")).toBe(parseSquare("h8"));
    expect(getCastlingSquare(setup, "b", "q")).toBe(parseSquare("a8"));
});

test("should get the correct castling square in FRC 1", () => {
    const setup = parseFen("bbqnnrkr/pppppppp/8/8/8/8/PPPPPPPP/BBQNNRKR w KQkq - 0 1").unwrap();
    expect(getCastlingSquare(setup, "w", "k")).toBe(parseSquare("h1"));
    expect(getCastlingSquare(setup, "w", "q")).toBe(parseSquare("f1"));
    expect(getCastlingSquare(setup, "b", "k")).toBe(parseSquare("h8"));
    expect(getCastlingSquare(setup, "b", "q")).toBe(parseSquare("f8"));
});

test("should get the correct castling square in FRC 500", () => {
    const setup = parseFen("brqnknrb/pppppppp/8/8/8/8/PPPPPPPP/BRQNKNRB w KQkq - 0 1").unwrap();
    expect(getCastlingSquare(setup, "w", "k")).toBe(parseSquare("g1"));
    expect(getCastlingSquare(setup, "w", "q")).toBe(parseSquare("b1"));
    expect(getCastlingSquare(setup, "b", "k")).toBe(parseSquare("g8"));
    expect(getCastlingSquare(setup, "b", "q")).toBe(parseSquare("b8"));
});

test("should get the correct castling square in FRC 600", () => {
    const setup = parseFen("rqbnkrnb/pppppppp/8/8/8/8/PPPPPPPP/RQBNKRNB w KQkq - 0 1").unwrap();
    expect(getCastlingSquare(setup, "w", "k")).toBe(parseSquare("f1"));
    expect(getCastlingSquare(setup, "w", "q")).toBe(parseSquare("a1"));
    expect(getCastlingSquare(setup, "b", "k")).toBe(parseSquare("f8"));
    expect(getCastlingSquare(setup, "b", "q")).toBe(parseSquare("a8"));
});

test("should get the correct castling square in FRC 608", () => {
    const setup = parseFen("rqnkrnbb/pppppppp/8/8/8/8/PPPPPPPP/RQNKRNBB w EAea - 0 1").unwrap();
    expect(getCastlingSquare(setup, "w", "k")).toBe(parseSquare("e1"));
    expect(getCastlingSquare(setup, "w", "q")).toBe(parseSquare("a1"));
    expect(getCastlingSquare(setup, "b", "k")).toBe(parseSquare("e8"));
    expect(getCastlingSquare(setup, "b", "q")).toBe(parseSquare("a8"));
});

test("parses a uci move when the text is not san", () => {
    const pos = positionFromFen("rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1")[0]!;

    expect(parseSanOrUci(pos, "Nf3")).toEqual(parseUci("g1f3"));
    expect(parseSanOrUci(pos, "zzz")).toBeNull();

    // e4 is occupied, so e2e4 is not a legal SAN move; the UCI fallback must kick in
    const blocked = positionFromFen(
        "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 1",
    )[0]!;
    expect(parseSanOrUci(blocked, "e2e4")).toEqual(parseUci("e2e4"));
});

test("rejects a position with a lone pawn as non-OP1", () => {
    const lonePawn = positionFromFen("7k/8/8/8/8/8/P7/K7 w - - 0 1")[0]!;
    const playable = positionFromFen("7k/8/8/p5n1/8/8/P5N1/K7 w - - 0 1")[0]!;

    expect(isOp1(lonePawn)).toBe(false);
    expect(isOp1(playable)).toBe(true);
});

test("isOp1 rejects a king-and-pawn side and a position with no opposing pawns", () => {
    // Black is only a king and a pawn while white has pieces: the black-side guard fires.
    const blackKingPawn = positionFromFen("4k3/p7/8/8/8/8/8/R3K3 w - - 0 1")[0]!;
    expect(isOp1(blackKingPawn)).toBe(false);
    // Both sides have pieces, but the white pawn (a-file) never reaches the black pawn (h-file).
    const noOpposition = positionFromFen("r3k3/7p/8/8/8/8/p6R/R3K3 w - - 0 1")[0]!;
    expect(isOp1(noOpposition)).toBe(false);
});

test("getCastlingSquare has no square when that colour's king is missing", () => {
    // Black keeps a king and a queenside rook; white has a rook but no king.
    const setup = parseFen("r3k3/8/8/8/8/8/8/R7 w - - 0 1").unwrap();
    expect(getCastlingSquare(setup, "w", "k")).toBeUndefined();
    expect(getCastlingSquare(setup, "b", "q")).toBe(parseSquare("a8"));
});

test("swapMove flips the side to move or honours an explicit colour", () => {
    const fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
    expect(swapMove(fen).split(" ")[1]).toBe("b");
    expect(swapMove(fen, "white").split(" ")[1]).toBe("w");
});

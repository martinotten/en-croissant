import { parseUci } from "chessops";
import { expect, test } from "vitest";
import {
    findNextIncompleteIndex,
    nextRatingRange,
    puzzleOrientation,
    toSessionPuzzle,
} from "@/components/puzzles/puzzleSessionHelpers";
import {
    getNextSolutionMove,
    hintSquaresFor,
    isOnLastMove,
    nextHintShapes,
} from "@/components/puzzles/puzzleSolution";
import type { Completion, Puzzle } from "@/utils/puzzles";

function puzzle(id: number, completion: Completion = "incomplete", moves: string[] = ["e2e4"]) {
    return {
        id,
        fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1",
        moves,
        rating: 1500,
        rating_deviation: 80,
        popularity: 90,
        nb_plays: 100,
        completion,
    } satisfies Puzzle;
}

test("finds the next unfinished puzzle after the current one", () => {
    const puzzles = [puzzle(0, "correct"), puzzle(1), puzzle(2)];

    expect(findNextIncompleteIndex(puzzles, 0, false)).toBe(1);
});

test("wraps around to unfinished puzzles before the current one", () => {
    const puzzles = [puzzle(0), puzzle(1, "correct"), puzzle(2, "incorrect")];

    expect(findNextIncompleteIndex(puzzles, 1, false)).toBe(0);
});

test("reports nothing left when every puzzle is finished", () => {
    const puzzles = [puzzle(0, "correct"), puzzle(1, "incorrect")];

    expect(findNextIncompleteIndex(puzzles, 1, false)).toBe(-1);
});

test("stops searching when forced", () => {
    expect(findNextIncompleteIndex([puzzle(0)], 0, true)).toBe(-1);
});

test("keeps the rating window while not progressive", () => {
    expect(nextRatingRange([800, 1200], false, 1600)).toEqual([800, 1200]);
});

test("moves the window to the range just above the puzzle rating", () => {
    expect(nextRatingRange([800, 1200], true, 1600)).toEqual([1650, 1700]);
});

test("keeps the window when the puzzle has no rating yet", () => {
    expect(nextRatingRange([800, 1200], true, undefined)).toEqual([800, 1200]);
});

test("orients the puzzle for the side that answers", () => {
    expect(puzzleOrientation(puzzle(0))).toBe("black");

    const blackToMove = {
        ...puzzle(0),
        fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 1",
    };
    expect(puzzleOrientation(blackToMove)).toBe("white");
});

test("turns a stored puzzle into a session puzzle", () => {
    const raw = { ...puzzle(0, "incomplete"), moves: "e2e4 e7e5" } as unknown as Omit<
        Puzzle,
        "moves" | "completion"
    > & { moves: string };

    const session = toSessionPuzzle(raw);

    expect(session.moves).toEqual(["e2e4", "e7e5"]);
    expect(session.completion).toBe("incomplete");
    expect(session.id).toBe(0);
});

test("treats a missing move as the end of the solution", () => {
    expect(isOnLastMove(puzzle(0), null)).toBe(true);
    expect(isOnLastMove(undefined, parseUci("e2e4"))).toBe(true);
});

test("detects the last solution move", () => {
    const subject = puzzle(0, "incomplete", ["e2e4", "e7e5"]);

    expect(isOnLastMove(subject, parseUci("e2e4"))).toBe(false);
    expect(isOnLastMove(subject, parseUci("e7e5"))).toBe(true);
});

test("plays the move that follows the current one", () => {
    const subject = puzzle(0, "incomplete", ["e2e4", "e7e5"]);

    const next = getNextSolutionMove(subject, parseUci("e2e4"));

    expect(next).toEqual(parseUci("e7e5"));
});

test("has no follow-up without a puzzle or a move", () => {
    expect(getNextSolutionMove(undefined, parseUci("e2e4"))).toBeNull();
    expect(getNextSolutionMove(puzzle(0), null)).toBeNull();
});

test("has no follow-up after the final move", () => {
    expect(getNextSolutionMove(puzzle(0, "incomplete", ["e2e4"]), parseUci("e2e4"))).toBeNull();
});

test("has no follow-up for a dropped piece", () => {
    const dropped = puzzle(0, "incomplete", ["e2e4", "N@f3"]);

    expect(getNextSolutionMove(dropped, parseUci("e2e4"))).toBeNull();
});

test("points at the square of the next solution move", () => {
    const subject = puzzle(0, "incomplete", ["e2e4", "e7e5"]);

    expect(hintSquaresFor(subject, parseUci("e2e4"))).toEqual({ from: "e7", to: "e5" });
});

test("has no hint without a next move", () => {
    expect(hintSquaresFor(undefined, null)).toBeNull();
    expect(hintSquaresFor(puzzle(0, "incomplete", ["e2e4"]), parseUci("e2e4"))).toBeNull();
});

test("cycles a hint from arrow to nothing", () => {
    const withArrow = [{ orig: "e7", dest: "e5", brush: "green" }] as never[];

    expect(nextHintShapes(withArrow, "e7", "e5")).toEqual([]);
});

test("cycles a hint from circle to arrow", () => {
    const withCircle = [{ orig: "e7", brush: "green" }] as never[];

    const shapes = nextHintShapes(withCircle, "e7", "e5");

    expect(shapes).toEqual([{ orig: "e7", dest: "e5", brush: "green" }]);
});

test("adds the first hint arrow", () => {
    const shapes = nextHintShapes([{ orig: "a1", brush: "yellow" }] as never[], "e7", "e5");

    expect(shapes).toEqual([
        { orig: "a1", brush: "yellow" },
        { orig: "e7", dest: "e5", brush: "green" },
    ]);
});

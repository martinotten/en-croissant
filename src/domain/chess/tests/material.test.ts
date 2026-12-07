import { INITIAL_FEN } from "chessops/fen";
import { expect, test } from "vitest";
import { getMaterialDiff } from "../material";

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

test("getMaterialDiff counts the pieces each side lost", () => {
    const afterCaptures = getMaterialDiff(
        "rnb1kbnr/pppppppp/8/8/8/8/PPPPPPPP/RNB1KBNR w KQkq - 0 1",
    );
    expect(afterCaptures?.blackCaptured).toEqual({ p: 0, n: 0, b: 0, r: 0, q: 1 });
});

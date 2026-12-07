import { expect, test } from "vitest";
import { makeLan } from "../lan";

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

test("makeLan drops the promotion marker when there is none", () => {
    expect(makeLan({ move: { from: 27, to: 36, promotion: undefined }, san: "e5" })).toBe("d4-e5");
});

test("makeLan falls back to the san for a moveless node", () => {
    expect(makeLan({ move: null, san: "e4" })).toBe("e4");
});

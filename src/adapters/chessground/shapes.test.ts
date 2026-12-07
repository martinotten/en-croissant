import type { DrawShape } from "@lichess-org/chessground/draw";
import { describe, expect, it } from "vitest";
import type { BoardShape } from "@/domain/tree/shape";
import shapeFixture from "./fixtures/legacy-shape-a0.json";
import { toBoardShape, toBoardShapes, toChessgroundShape, toChessgroundShapes } from "./shapes";

describe("Chessground shape adapter", () => {
    it("round-trips the legacy a0 shape and every optional field", () => {
        const chessgroundShape = shapeFixture as DrawShape;
        const boardShape: BoardShape = toBoardShape(chessgroundShape);

        expect(boardShape).toEqual(shapeFixture);
        expect(toChessgroundShape(boardShape)).toEqual(shapeFixture);
        expect(boardShape.orig).toBe("a0");
        expect(boardShape).not.toBe(chessgroundShape);
        expect(boardShape.modifiers).not.toBe(chessgroundShape.modifiers);
        expect(boardShape.piece).not.toBe(chessgroundShape.piece);
        expect(boardShape.customSvg).not.toBe(chessgroundShape.customSvg);
        expect(boardShape.label).not.toBe(chessgroundShape.label);
    });

    it("copies every optional field back out, not just the coordinates", () => {
        const boardShape: BoardShape = {
            orig: "a1",
            dest: "b2",
            brush: "green",
            modifiers: { hilite: "blue", lineWidth: 2 },
            piece: { role: "knight", color: "white", scale: 0.8 },
            customSvg: { html: "<svg />" },
            label: { text: "!" },
        };

        const copy = toChessgroundShape(boardShape);

        expect(copy).toEqual(boardShape);
        expect(copy).not.toBe(boardShape);
        // `...shape` already carries the field, so only the identity proves the
        // optional re-spread ran instead of being dropped
        expect(copy.modifiers).not.toBe(boardShape.modifiers);
        expect(copy.piece).not.toBe(boardShape.piece);
        expect(copy.customSvg).not.toBe(boardShape.customSvg);
        expect(copy.label).not.toBe(boardShape.label);
    });

    it("maps a whole list in both directions", () => {
        const boardShapes: BoardShape[] = [{ orig: "h8" }, { orig: "a0", brush: "red" }];

        const chessground = toChessgroundShapes(boardShapes);

        expect(chessground).toHaveLength(2);
        expect(chessground[0]).toEqual({ orig: "h8" });
        expect(toBoardShapes(chessground)).toEqual(boardShapes);
        expect(toBoardShapes(chessground)[1]).not.toBe(boardShapes[1]);
    });

    it("preserves shapes with only required coordinates", () => {
        const shape: BoardShape = { orig: "h8" };
        expect(toBoardShape(toChessgroundShape(shape))).toEqual(shape);
    });
});

import { describe, expect, it } from "vitest";
import { addPieceSymbol } from "../figurine";

describe("addPieceSymbol", () => {
    it("replaces the piece letter with its symbol", () => {
        expect(addPieceSymbol("Kxe5")).toBe("♔xe5");
        expect(addPieceSymbol("Qh5")).toBe("♕h5");
        expect(addPieceSymbol("Rad1")).toBe("♖ad1");
        expect(addPieceSymbol("Bxc6")).toBe("♗xc6");
        expect(addPieceSymbol("Nd7")).toBe("♘d7");
    });

    it("keeps pawn and castling moves untouched", () => {
        expect(addPieceSymbol("e4")).toBe("e4");
        expect(addPieceSymbol("O-O")).toBe("O-O");
        expect(addPieceSymbol("exd5")).toBe("exd5");
    });

    it("keeps an empty move untouched", () => {
        expect(addPieceSymbol("")).toBe("");
    });
});

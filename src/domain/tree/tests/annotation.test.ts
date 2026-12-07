import { describe, expect, it } from "vitest";
import { ANNOTATION_GROUPS, isBasicAnnotation } from "@/domain/annotation/annotation";
import { addPieceSymbol, ANNOTATION_NAGS, NAG_INFO } from "../annotation";

describe("NAG_INFO", () => {
    it("maps the common nags to their annotation symbols", () => {
        expect(NAG_INFO.get("$1")).toBe("!");
        expect(NAG_INFO.get("$2")).toBe("?");
        expect(NAG_INFO.get("$3")).toBe("!!");
        expect(NAG_INFO.get("$4")).toBe("??");
        expect(NAG_INFO.get("$7")).toBe("□");
        expect(NAG_INFO.get("$9")).toBe("⊗");
        expect(NAG_INFO.get("$10")).toBe("=");
        expect(NAG_INFO.get("$146")).toBe("N");
    });

    it("maps both nags of a pair to the same symbol", () => {
        expect(NAG_INFO.get("$22")).toBe(NAG_INFO.get("$23"));
        expect(NAG_INFO.get("$32")).toBe(NAG_INFO.get("$33"));
        expect(NAG_INFO.get("$132")).toBe(NAG_INFO.get("$133"));
    });

    it("returns undefined for unmapped nags", () => {
        expect(NAG_INFO.get("$99")).toBeUndefined();
        expect(NAG_INFO.get("$0")).toBeUndefined();
    });
});

describe("ANNOTATION_NAGS", () => {
    it("maps every annotation back to a nag", () => {
        expect(ANNOTATION_NAGS[""]).toBe(0);
        expect(ANNOTATION_NAGS["!"]).toBe(1);
        expect(ANNOTATION_NAGS["⨀"]).toBe(22);
        expect(ANNOTATION_NAGS["⊗"]).toBe(9);
        expect(ANNOTATION_NAGS["N"]).toBe(146);
    });

    it("uses the lowest nag of every annotation as its canonical nag", () => {
        for (const annotation of new Set(NAG_INFO.values())) {
            const nags = [...NAG_INFO.entries()]
                .filter(([, symbol]) => symbol === annotation)
                .map(([nag]) => Number(nag.slice(1)));
            expect(ANNOTATION_NAGS[annotation]).toBe(Math.min(...nags));
        }
    });
});

describe("ANNOTATION_GROUPS", () => {
    it("classifies the basic annotations", () => {
        for (const annotation of ["!", "!!", "?", "??", "!?", "?!"] as const) {
            expect(ANNOTATION_GROUPS[annotation]).toBe("basic");
        }
    });

    it("classifies the advantage annotations", () => {
        for (const annotation of ["+-", "±", "⩲", "=", "∞", "⩱", "∓", "-+"] as const) {
            expect(ANNOTATION_GROUPS[annotation]).toBe("advantage");
        }
    });

    it("leaves other annotations ungrouped", () => {
        expect(ANNOTATION_GROUPS.N).toBeUndefined();
        expect(ANNOTATION_GROUPS["↑"]).toBeUndefined();
        expect(ANNOTATION_GROUPS[""]).toBeUndefined();
    });
});

describe("isBasicAnnotation", () => {
    it("accepts the basic annotations", () => {
        for (const annotation of ["!", "!!", "?", "??", "!?", "?!"]) {
            expect(isBasicAnnotation(annotation)).toBe(true);
        }
    });

    it("rejects any other string", () => {
        for (const annotation of ["", "N", "↑", "-+", "nonsense"]) {
            expect(isBasicAnnotation(annotation)).toBe(false);
        }
    });
});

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

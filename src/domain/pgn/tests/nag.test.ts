import { describe, expect, it } from "vitest";
import { ANNOTATION_NAGS, NAG_INFO } from "../nag";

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

import { describe, expect, it } from "vitest";
import { ANNOTATION_GROUPS, isBasicAnnotation, type Annotation } from "../annotation";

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

    it("is frozen so the canonical table cannot change", () => {
        expect(Object.isFrozen(ANNOTATION_GROUPS)).toBe(true);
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

    it("matches the explicit basic list for every annotation and non-annotation string", () => {
        const annotations: Annotation[] = [
            "",
            "!",
            "!!",
            "?",
            "??",
            "!?",
            "?!",
            "+-",
            "±",
            "⩲",
            "=",
            "∞",
            "⩱",
            "∓",
            "-+",
            "N",
            "↑↑",
            "↑",
            "→",
            "⇆",
            "=∞",
            "⊕",
            "∆",
            "□",
            "⨀",
            "⊗",
        ];
        const basicList = ["!", "!!", "?", "??", "!?", "?!"];
        for (const value of [...annotations, "", "foo", "constructor", "toString"]) {
            expect(isBasicAnnotation(value)).toBe(basicList.includes(value));
        }
    });

    it("rejects prototype-chain names", () => {
        for (const key of ["__proto__", "constructor", "toString", "hasOwnProperty"]) {
            expect(isBasicAnnotation(key)).toBe(false);
        }
    });

    it("accepts exactly the six basic glyphs and no other annotation", () => {
        const basic = ["!", "!!", "?", "??", "!?", "?!"];
        const others: Annotation[] = [
            "",
            "+-",
            "±",
            "⩲",
            "=",
            "∞",
            "⩱",
            "∓",
            "-+",
            "N",
            "↑↑",
            "↑",
            "→",
            "⇆",
            "=∞",
            "⊕",
            "∆",
            "□",
            "⨀",
            "⊗",
        ];
        for (const annotation of [...basic, ...others]) {
            expect(isBasicAnnotation(annotation)).toBe(basic.includes(annotation));
        }
    });

    it("ignores entries added to the table after load", () => {
        // The predicate captures the own "basic" keys once at module load, so
        // a later table mutation cannot make isBasicAnnotation("N") contradict
        // its type predicate. Pre-fix the table was mutable and stuck.
        if (!Object.isFrozen(ANNOTATION_GROUPS)) ANNOTATION_GROUPS.N = "basic";
        expect(isBasicAnnotation("N")).toBe(false);
    });
});

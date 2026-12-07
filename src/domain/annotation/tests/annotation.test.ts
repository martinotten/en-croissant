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
});

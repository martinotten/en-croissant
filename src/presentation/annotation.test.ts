import { describe, expect, it, test } from "vitest";
import { ANNOTATION_GROUPS } from "@/domain/annotation/annotation";
import type { Annotation } from "@/domain/annotation/annotation";
import { ANNOTATION_NAGS, NAG_INFO } from "@/domain/pgn/nag";
import { ANNOTATION_INFO } from "./annotation";

const expectedDisplayInfo: Record<
    string,
    { name: string; translationKey?: string; color?: string }
> = {
    "": { name: "None", color: "gray" },
    "!!": { name: "Brilliant", translationKey: "Brilliant", color: "cyan" },
    "!": { name: "Good", translationKey: "Good", color: "teal" },
    "!?": { name: "Interesting", translationKey: "Interesting", color: "lime" },
    "?!": { name: "Dubious", translationKey: "Dubious", color: "yellow" },
    "?": { name: "Mistake", translationKey: "Mistake", color: "orange" },
    "??": { name: "Blunder", translationKey: "Blunder", color: "red" },
    "+-": { name: "White is winning", translationKey: "WhiteWinning" },
    "±": { name: "White has a clear advantage", translationKey: "WhiteAdvantage" },
    "⩲": { name: "White has a slight advantage", translationKey: "WhiteEdge" },
    "=": { name: "Equal position", translationKey: "Equal" },
    "∞": { name: "Unclear position", translationKey: "Unclear" },
    "⩱": { name: "Black has a slight advantage", translationKey: "BlackEdge" },
    "∓": { name: "Black has a clear advantage", translationKey: "BlackAdvantage" },
    "-+": { name: "Black is winning", translationKey: "BlackWinning" },
    N: { name: "Novelty", translationKey: "Novelty" },
    "↑↑": { name: "Development", translationKey: "Development" },
    "↑": { name: "Initiative", translationKey: "Initiative" },
    "→": { name: "Attack", translationKey: "Attack" },
    "⇆": { name: "Counterplay", translationKey: "Counterplay" },
    "=∞": { name: "With compensation", translationKey: "WithCompensation" },
    "⊕": { name: "Time Trouble", translationKey: "TimeTrouble" },
    "∆": { name: "With the idea", translationKey: "WithIdea" },
    "□": { name: "Only move", translationKey: "OnlyMove" },
    "⨀": { name: "Zugzwang", translationKey: "Zugzwang" },
    "⊗": { name: "Miss", translationKey: "Miss", color: "red" },
};

describe("annotation presentation metadata", () => {
    it("keeps display metadata aligned with the domain NAG and group policies", () => {
        expect(Object.keys(ANNOTATION_INFO).sort()).toEqual(Object.keys(ANNOTATION_NAGS).sort());
        for (const [annotation, info] of Object.entries(ANNOTATION_INFO)) {
            expect(info.nag).toBe(ANNOTATION_NAGS[annotation as keyof typeof ANNOTATION_NAGS]);
            expect(info.group).toBe(
                ANNOTATION_GROUPS[annotation as keyof typeof ANNOTATION_GROUPS],
            );
        }
    });

    it("pins every label, translation key and color", () => {
        const displayInfo = Object.fromEntries(
            Object.entries(ANNOTATION_INFO).map(([annotation, info]) => [
                annotation,
                {
                    name: info.name,
                    translationKey: info.translationKey,
                    color: info.color,
                },
            ]),
        );

        expect(displayInfo).toEqual(expectedDisplayInfo);
    });

    it("leaves the symbolic annotations ungrouped", () => {
        expect(ANNOTATION_INFO["⊗"]).toMatchObject({ nag: 9 });
        expect(ANNOTATION_INFO["⊗"].group).toBeUndefined();
        expect(ANNOTATION_INFO["∞"]).toMatchObject({ group: "advantage", nag: 13 });
        expect(ANNOTATION_INFO[""].group).toBeUndefined();
        expect(ANNOTATION_INFO[""].nag).toBe(0);
    });
});

test("NAGs are consistent", () => {
    for (const k of Object.keys(ANNOTATION_INFO)) {
        if (k === "") continue;
        const nag = ANNOTATION_INFO[k as Annotation].nag!;
        expect(NAG_INFO.get(`$${nag}`)).toBe(k);
    }
});

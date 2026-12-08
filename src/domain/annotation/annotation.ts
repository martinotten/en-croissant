export type Annotation =
    | ""
    | "!"
    | "!!"
    | "?"
    | "??"
    | "!?"
    | "?!"
    | "+-"
    | "±"
    | "⩲"
    | "="
    | "∞"
    | "⩱"
    | "∓"
    | "-+"
    | "N"
    | "↑↑"
    | "↑"
    | "→"
    | "⇆"
    | "=∞"
    | "⊕"
    | "∆"
    | "□"
    | "⨀"
    | "⊗";

export const ANNOTATION_GROUPS: Partial<Record<Annotation, "basic" | "advantage">> = Object.freeze({
    "!!": "basic",
    "!": "basic",
    "!?": "basic",
    "?!": "basic",
    "?": "basic",
    "??": "basic",
    "+-": "advantage",
    "±": "advantage",
    "⩲": "advantage",
    "=": "advantage",
    "∞": "advantage",
    "⩱": "advantage",
    "∓": "advantage",
    "-+": "advantage",
});

/**
 * Own "basic" keys captured once at module load, so a later mutation of the
 * table or a prototype-chain name ("constructor", "__proto__", …) cannot
 * leak into the predicate.
 */
const BASIC_ANNOTATIONS: ReadonlySet<string> = new Set(
    Object.entries(ANNOTATION_GROUPS)
        .filter(([, group]) => group === "basic")
        .map(([annotation]) => annotation),
);

export function isBasicAnnotation(
    annotation: string,
): annotation is "!" | "!!" | "?" | "??" | "!?" | "?!" {
    return BASIC_ANNOTATIONS.has(annotation);
}

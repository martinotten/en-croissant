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

export const ANNOTATION_GROUPS: Partial<Record<Annotation, "basic" | "advantage">> = {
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
};

export function isBasicAnnotation(
    annotation: string,
): annotation is "!" | "!!" | "?" | "??" | "!?" | "?!" {
    return ANNOTATION_GROUPS[annotation as Annotation] === "basic";
}

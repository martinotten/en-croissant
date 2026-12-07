export type ScoreValue =
    | { type: "cp"; value: number }
    | { type: "mate"; value: number }
    | { type: "dtz"; value: number };

export type Score = {
    value: ScoreValue;
    wdl: [number, number, number] | null;
};

/** Structural portion of engine output consumed by tree analysis transitions. */
export type AnalysisMove = {
    nodes: number;
    depth: number;
    multipv: number;
    score: Score;
    nps: number;
    uciMoves: string[];
    sanMoves: string[];
};

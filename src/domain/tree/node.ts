import type { Move } from "chessops";
import type { Annotation } from "@/domain/annotation/annotation";
import type { GameHeaders } from "@/domain/game/headers";
import type { Score } from "@/domain/score/types";
import type { Seconds } from "@/domain/time/timeControl";
import type { BoardShape } from "./shape";

export interface TreeState {
    root: TreeNode;
    headers: GameHeaders;
    position: number[];
    dirty: boolean;
    report: ReportState;
}

export interface TreeNode {
    fen: string;
    move: Move | null;
    san: string | null;
    children: TreeNode[];
    score: Score | null;
    depth: number | null;
    halfMoves: number;
    shapes: BoardShape[];
    annotations: Annotation[];
    comment: string;
    clock?: Seconds;
    elapsedTime?: number;
    unknownNags?: number[];
    // Raw PGN comments before the first move of this variation.
    startingComments?: string[];
}

export type ReportState = {
    inProgress: boolean;
};

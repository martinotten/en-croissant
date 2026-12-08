import type { Color } from "chessops";
import { isBasicAnnotation } from "@/domain/annotation/annotation";
import { getAccuracy, getCPLoss } from "@/domain/score/evaluation";
import type { Score } from "@/domain/score/types";
import type { TreeNode } from "@/domain/tree/node";

// Exported for unit tests only.
export const INITIAL_SCORE: Score = {
    value: {
        type: "cp",
        value: 15,
    },
    wdl: null,
};

type ColorMap<T> = {
    [key in Color]: T;
};

// Exported for unit tests only.
export function mean(arr: number[]): number {
    return arr.reduce((a, b) => a + b, 0) / arr.length;
}

// Exported for unit tests only.
export function harmonicMean(arr: number[]): number {
    const sum = arr.reduce((a, b) => a + 1 / Math.max(1, b), 0);
    return arr.length / sum;
}

export function getGameStats(root: TreeNode) {
    const whiteAnnotations = {
        "??": 0,
        "?": 0,
        "?!": 0,
        "!!": 0,
        "!": 0,
        "!?": 0,
    };

    const blackAnnotations = {
        "??": 0,
        "?": 0,
        "?!": 0,
        "!!": 0,
        "!": 0,
        "!?": 0,
    };

    if (root.children.length === 0) {
        return {
            whiteCPL: 0,
            blackCPL: 0,
            whiteAccuracy: 0,
            blackAccuracy: 0,
            whiteAnnotations,
            blackAnnotations,
        };
    }

    let prevScore: Score = root.score ?? INITIAL_SCORE;
    const cplosses: ColorMap<number[]> = {
        white: [],
        black: [],
    };
    const accuracies: ColorMap<number[]> = {
        white: [],
        black: [],
    };
    let node = root;
    while (node.children.length > 0) {
        node = node.children[0];
        for (const annotation of node.annotations) {
            if (isBasicAnnotation(annotation)) {
                if (node.halfMoves % 2 === 1) {
                    whiteAnnotations[annotation]++;
                } else {
                    blackAnnotations[annotation]++;
                }
            }
        }
        const color = node.halfMoves % 2 === 1 ? "white" : "black";
        if (node.score) {
            cplosses[color].push(getCPLoss(prevScore.value, node.score.value, color));
            accuracies[color].push(getAccuracy(prevScore.value, node.score.value, color));
            prevScore = node.score;
        }
    }
    const whiteCPL = mean(cplosses.white);
    const blackCPL = mean(cplosses.black);
    const whiteAccuracy = harmonicMean(accuracies.white);
    const blackAccuracy = harmonicMean(accuracies.black);

    return {
        whiteCPL,
        blackCPL,
        whiteAccuracy,
        blackAccuracy,
        whiteAnnotations,
        blackAnnotations,
    };
}

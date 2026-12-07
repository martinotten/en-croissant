import type { Opening } from "@/utils/db";
import type { PositionMove } from "@/utils/repertoire";
import type { TreeNode } from "@/domain/tree/node";
import { getNodeAtPath } from "@/domain/tree/path";

export function formatMoveNotation(halfMoves: number, san: string): string {
    const moveNum = Math.ceil(halfMoves / 2);
    const isWhite = halfMoves % 2 === 1;
    return `${moveNum}${isWhite ? "." : "..."} ${san}`;
}

export function getCoverageColor(coverage: number): string {
    if (coverage <= 0) return "gray";
    if (coverage < 0.33) return "red";
    if (coverage < 0.67) return "yellow";
    return "green";
}

export function buildPositionMoves({
    rawOpenings,
    currentNodeChildren,
    position,
    coverageMap,
}: {
    rawOpenings: Opening[];
    currentNodeChildren: TreeNode[];
    position: number[];
    coverageMap: Map<string, number>;
}): PositionMove[] {
    const total = rawOpenings.reduce((acc, op) => acc + op.total, 0);

    const fromDb: PositionMove[] = rawOpenings
        .map((op) => {
            const games = op.total;
            const completedGames = op.white + op.black + op.draw;
            const childIndex = currentNodeChildren.findIndex((c) => c.san === op.move);
            const inRepertoire = childIndex !== -1;
            const coveragePath = [...position, childIndex].join(",");
            const coverage = inRepertoire ? (coverageMap.get(coveragePath) ?? 0) : 0;

            return {
                san: op.move,
                games,
                totalGames: total,
                frequency: total > 0 ? games / total : 0,
                white: completedGames > 0 ? op.white / completedGames : 0,
                draw: completedGames > 0 ? op.draw / completedGames : 0,
                black: completedGames > 0 ? op.black / completedGames : 0,
                inRepertoire,
                coverage,
                childIndex,
            };
        })
        .sort((a, b) => b.frequency - a.frequency);

    // Include repertoire children not found in the DB
    const dbSans = new Set(rawOpenings.map((op) => op.move));
    const fromTree: PositionMove[] = currentNodeChildren
        .map((child, idx) => ({ child, idx }))
        .filter(
            (entry): entry is { child: TreeNode & { san: string }; idx: number } =>
                entry.child.san !== null && !dbSans.has(entry.child.san),
        )
        .map(({ child, idx }) => {
            const coveragePath = [...position, idx].join(",");
            return {
                san: child.san,
                games: 0,
                totalGames: total,
                frequency: 0,
                white: 0,
                draw: 0,
                black: 0,
                inRepertoire: true,
                coverage: coverageMap.get(coveragePath) ?? 0,
                childIndex: idx,
            };
        });

    return [...fromDb, ...fromTree];
}

export type ResponseRow = {
    san: string;
    halfMoves: number;
    dbGames: number;
    dbFrequency: number;
    white: number;
    draw: number;
    black: number;
    coverage: number;
    childPath: number[];
};

export function buildResponses({
    currentNodeChildren,
    positionMoves,
    position,
    coverageMap,
    isUserTurn,
    hasResponses,
}: {
    currentNodeChildren: TreeNode[];
    positionMoves: PositionMove[];
    position: number[];
    coverageMap: Map<string, number>;
    isUserTurn: boolean;
    hasResponses: boolean;
}): ResponseRow[] {
    if (!isUserTurn || !hasResponses) return [];
    return currentNodeChildren.map((child, idx) => {
        const dbEntry = positionMoves.find((pm) => pm.san === child.san);
        const coveragePath = [...position, idx].join(",");
        const coverage = coverageMap.get(coveragePath) ?? 0;
        return {
            san: child.san || "",
            halfMoves: child.halfMoves,
            dbGames: dbEntry?.games ?? 0,
            dbFrequency: dbEntry?.frequency ?? 0,
            white: dbEntry?.white ?? 0,
            draw: dbEntry?.draw ?? 0,
            black: dbEntry?.black ?? 0,
            coverage,
            childPath: [...position, idx],
        };
    });
}

export function splitRelevantRare(
    positionMoves: PositionMove[],
    minGames: number,
    isUserTurn: boolean,
): { relevant: PositionMove[]; rare: PositionMove[] } {
    if (isUserTurn) return { relevant: [], rare: [] };
    return {
        relevant: positionMoves.filter((m) => m.games >= minGames),
        rare: positionMoves.filter((m) => m.games < minGames),
    };
}

export function gapLabel(root: TreeNode, gap: number[] | null): string | null {
    if (!gap) return null;
    const node = getNodeAtPath(root, gap);
    if (!node || !node.san) return null;
    return formatMoveNotation(node.halfMoves, node.san);
}

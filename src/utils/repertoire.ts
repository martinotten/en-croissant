import { searchPosition } from "./db";
import type { TreeNode } from "@/domain/tree/node";
import { treeIterator } from "./treeReducer";
import { TreeStoreState } from "@/state/store/tree";
import { memoize } from "proxy-memoize";

/**
 * Resolves `startPath` to a node **and the path that node really occupies**
 * (C-32): an exact child-index walk. On the first index that misses, the
 * nearest valid ancestor comes back together with its real path (the resolvable
 * prefix of `startPath`), so the keys the coverage maps write always match the
 * tree. `getNodeAtPath`'s ancestor fallback alone would hide the violation
 * while the stale suffix kept leaking into the written keys.
 */
function resolveStartPath(root: TreeNode, startPath: number[]): { node: TreeNode; path: number[] } {
    let currentNode = root;
    const path: number[] = [];
    for (const index of startPath) {
        if (!currentNode.children || index < 0 || index >= currentNode.children.length) break;
        currentNode = currentNode.children[index];
        path.push(index);
    }
    return { node: currentNode, path };
}

export type PositionMove = {
    san: string;
    games: number;
    totalGames: number;
    frequency: number;
    white: number;
    draw: number;
    black: number;
    inRepertoire: boolean;
    coverage: number;
    childIndex: number;
};

/**
 * The coverage transaction: one run, one key space (C-31). Every map key is
 * `path.join(",")` — the **full path from `root`**, the tree this run
 * computed — and `coverageMap`, `gamesMap` and `missingGamesMap` are all
 * written together at every exit. `startPath` is resolved to the nearest real
 * path first (C-32), so the written keys always match the tree; readers
 * (`findNextGap`, `findBiggestGap`, `movesHelpers.ts`) must query with paths
 * inside that subtree.
 */
export async function computeTreeCoverage(
    root: TreeNode,
    userColor: "white" | "black",
    dbPath: string,
    minGames: number,
    startPath: number[] = [],
    signal?: AbortSignal,
): Promise<{
    coverageMap: Map<string, number>;
    gamesMap: Map<string, number>;
    missingGamesMap: Map<string, number>;
}> {
    const userParity = userColor === "white" ? 0 : 1;
    const coverageMap = new Map<string, number>();
    const gamesMap = new Map<string, number>();
    const missingGamesMap = new Map<string, number>();
    const fenCoverageCache = new Map<string, Promise<number>>();
    const fenMissingCache = new Map<string, number>();
    // FENs whose cached promise is an ancestor on the current computation
    // stack (C-34): a leaf reaching one of them recomputes instead of
    // awaiting the cycle.
    const inFlightFens = new Set<string>();

    async function getDbMoves(
        fen: string,
    ): Promise<{ moves: { move: string; games: number }[]; total: number }> {
        signal?.throwIfAborted();
        try {
            const [openings] = await searchPosition(
                {
                    path: dbPath,
                    position: { fen, type_: "exact" },
                },
                "coverage-calc",
            );
            signal?.throwIfAborted();

            const summary = openings.find((op) => op.move === "*");
            const moves = openings
                .filter((op) => op.move !== "*")
                .map((op) => ({
                    move: op.move,
                    games: op.total,
                }));

            const gamesEndingHere = summary?.total ?? 0;

            const gamesContinuing = moves.reduce((acc, m) => acc + m.games, 0);

            const total = gamesEndingHere + gamesContinuing;

            return { moves, total };
        } catch {
            signal?.throwIfAborted();
            return { moves: [], total: 0 };
        }
    }

    async function compute(node: TreeNode, path: number[]): Promise<number> {
        signal?.throwIfAborted();
        const pathKey = path.join(",");

        if (node.children.length === 0 && fenCoverageCache.has(node.fen)) {
            if (inFlightFens.has(node.fen)) {
                // C-34: the cached promise belongs to an ancestor still on the
                // computation stack — awaiting it would cycle (the ancestor is
                // awaiting this very leaf). Recompute directly instead; the
                // hang becomes a recompute.
                return computeNode(node, path);
            }
            // C-33 (deliberate, pinned): coverage is first-writer-wins — the
            // cached promise's writer keeps its value; the missing count is
            // last-writer-wins — `fenMissingCache` reflects whichever subtree
            // wrote it most recently.
            const transpositionCoverage = await fenCoverageCache.get(node.fen)!;
            coverageMap.set(pathKey, transpositionCoverage);
            const { total: totalGames } = await getDbMoves(node.fen);
            gamesMap.set(pathKey, totalGames);
            missingGamesMap.set(pathKey, fenMissingCache.get(node.fen) ?? 0);
            return transpositionCoverage;
        }

        if (node.children.length > 0 && !fenCoverageCache.has(node.fen)) {
            const promise = computeNode(node, path);
            // C-33: first-writer-wins for coverage — the fen is cached only
            // while absent. C-34: mark the fen in flight so a same-fen leaf
            // below recomputes instead of awaiting this promise.
            inFlightFens.add(node.fen);
            fenCoverageCache.set(node.fen, promise);
            promise.then(
                () => inFlightFens.delete(node.fen),
                () => inFlightFens.delete(node.fen),
            );
            return promise;
        }

        return computeNode(node, path);
    }

    async function computeNode(node: TreeNode, path: number[]): Promise<number> {
        const pathKey = path.join(",");

        const { moves: dbMoves, total: totalGames } = await getDbMoves(node.fen);
        gamesMap.set(pathKey, totalGames);

        if (totalGames < minGames) {
            coverageMap.set(pathKey, 1);
            missingGamesMap.set(pathKey, 0);
            fenMissingCache.set(node.fen, 0);
            return 1;
        }

        const isOpponentTurn = node.halfMoves % 2 !== userParity;

        if (isOpponentTurn) {
            if (node.children.length === 0) {
                const partialCoverage = Math.min(minGames / totalGames, 1);
                coverageMap.set(pathKey, partialCoverage);
                const maxMissing = dbMoves
                    .filter((m) => m.games >= minGames)
                    .reduce((max, m) => Math.max(max, m.games), 0);
                missingGamesMap.set(pathKey, maxMissing);
                fenMissingCache.set(node.fen, maxMissing);
                return partialCoverage;
            }
            const significantMoves = dbMoves.filter((m) => m.games >= minGames);
            const significantTotal = significantMoves.reduce((acc, m) => acc + m.games, 0);

            if (significantTotal === 0) {
                coverageMap.set(pathKey, 1);
                missingGamesMap.set(pathKey, 0);
                fenMissingCache.set(node.fen, 0);
                return 1;
            }

            let coverage = 0;
            let maxMissingChildGames = 0;
            for (const dbMove of significantMoves) {
                const childIdx = node.children.findIndex((c) => c.san === dbMove.move);
                if (childIdx !== -1) {
                    const frequency = dbMove.games / significantTotal;
                    const childCoverage = await compute(node.children[childIdx], [
                        ...path,
                        childIdx,
                    ]);
                    coverage += frequency * childCoverage;
                } else {
                    if (dbMove.games > maxMissingChildGames) {
                        maxMissingChildGames = dbMove.games;
                    }
                }
            }
            coverageMap.set(pathKey, coverage);
            missingGamesMap.set(pathKey, maxMissingChildGames);
            fenMissingCache.set(node.fen, maxMissingChildGames);
            return coverage;
        }
        if (node.children.length === 0) {
            coverageMap.set(pathKey, 0);
            missingGamesMap.set(pathKey, totalGames);
            fenMissingCache.set(node.fen, totalGames);
            return 0;
        }
        const childCoverage = await compute(node.children[0], [...path, 0]);
        coverageMap.set(pathKey, childCoverage);
        missingGamesMap.set(pathKey, 0);
        fenMissingCache.set(node.fen, 0);
        return childCoverage;
    }

    const { node: startNode, path: resolvedStart } = resolveStartPath(root, startPath);
    await compute(startNode, resolvedStart);
    return { coverageMap, gamesMap, missingGamesMap };
}

/**
 * Queries above `startPath` yield all-missing keys (`?? 0` reads coverage 0,
 * games 0) → `games < minGames` prunes every subtree → `null`. That is by
 * design (C-31): `useRepertoireGaps.ts` calls this with the **current
 * position** as the search root while coverage was computed from
 * `headers.start`; navigating above the start reads as "no gap", which is
 * what `RepertoireInfo.tsx`'s `isBeforeStart` handling pairs with. A stale
 * `startPath` resolves to the nearest real path (C-32), so the start node
 * itself is always excluded by the *real* path.
 */
export function findNextGap(
    root: TreeNode,
    startPath: number[],
    userColor: "white" | "black",
    coverageMap: Map<string, number>,
    gamesMap: Map<string, number>,
    minGames: number,
): number[] | null {
    const userParity = userColor === "white" ? 0 : 1;
    const { node: startNode, path: resolvedStart } = resolveStartPath(root, startPath);

    function findNextInSubtree(node: TreeNode, path: number[]): number[] | null {
        const pathKey = path.join(",");
        const coverage = coverageMap.get(pathKey) ?? 0;
        const games = gamesMap.get(pathKey) ?? 0;

        if (coverage >= 1 || games < minGames) {
            return null;
        }

        const isUserTurn = node.halfMoves % 2 === userParity;

        for (let i = 0; i < node.children.length; i++) {
            const result = findNextInSubtree(node.children[i], [...path, i]);
            if (result) return result;
        }

        if (path.length > resolvedStart.length) {
            if (isUserTurn && node.children.length === 0) {
                return path;
            }

            if (!isUserTurn) {
                return path;
            }
        }

        return null;
    }

    return findNextInSubtree(startNode, resolvedStart);
}

export function findBiggestGap(
    root: TreeNode,
    userColor: "white" | "black",
    coverageMap: Map<string, number>,
    gamesMap: Map<string, number>,
    missingGamesMap: Map<string, number>,
    minGames: number,
    startPath: number[] = [],
): number[] | null {
    const userParity = userColor === "white" ? 0 : 1;
    const { node: startNode, path: resolvedStart } = resolveStartPath(root, startPath);

    let maxMissing = -1;
    let bestPath: number[] | null = null;

    function traverse(node: TreeNode, path: number[]): boolean {
        const pathKey = path.join(",");
        const coverage = coverageMap.get(pathKey) ?? 0;
        const games = gamesMap.get(pathKey) ?? 0;
        const missing = missingGamesMap.get(pathKey) ?? 0;

        if (coverage >= 1 || games < minGames) {
            return false;
        }

        const isUserTurn = node.halfMoves % 2 === userParity;

        let childHasGap = false;
        for (let i = 0; i < node.children.length; i++) {
            const hasGap = traverse(node.children[i], [...path, i]);
            if (hasGap) {
                childHasGap = true;
            }
        }

        if (path.length > resolvedStart.length) {
            let isGap = false;
            if (isUserTurn && node.children.length === 0) {
                isGap = true;
            } else if (!isUserTurn && !childHasGap) {
                isGap = true;
            }

            if (isGap) {
                if (missing > maxMissing) {
                    maxMissing = missing;
                    bestPath = path;
                } else if (missing === maxMissing && bestPath !== null) {
                    if (path.length < bestPath.length) {
                        bestPath = path;
                    }
                }
            }
        }

        return true;
    }

    traverse(startNode, resolvedStart);
    return bestPath;
}

function getTreeStats(root: TreeNode) {
    const iterator = treeIterator(root);
    const tree = Array.from(iterator);
    const total = tree.length - 1;
    const leafs = tree.filter((item) => item.node.children.length === 0).length;
    const depth = tree.reduce((acc, item) => {
        if (item.position.length > acc) {
            return item.position.length;
        }
        return acc;
    }, 0);
    return { total, leafs, depth };
}

export const getStats = memoize((store: TreeStoreState) => getTreeStats(store.root));

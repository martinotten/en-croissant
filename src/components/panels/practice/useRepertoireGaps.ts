import { useMemo } from "react";
import { findBiggestGap, findNextGap } from "@/utils/repertoire";
import type { TreeNode } from "@/utils/treeReducer";

export function useRepertoireGaps({
    root,
    position,
    orientation,
    coverageMap,
    gamesMap,
    missingGamesMap,
    minGames,
    startPath,
}: {
    root: TreeNode;
    position: number[];
    orientation: "white" | "black";
    coverageMap: Map<string, number>;
    gamesMap: Map<string, number>;
    missingGamesMap: Map<string, number>;
    minGames: number;
    startPath: number[];
}) {
    const nextGap = useMemo(
        () => findNextGap(root, position, orientation, coverageMap, gamesMap, minGames),
        [root, position, orientation, coverageMap, gamesMap, minGames],
    );

    const biggestGap = useMemo(
        () =>
            findBiggestGap(
                root,
                orientation,
                coverageMap,
                gamesMap,
                missingGamesMap,
                minGames,
                startPath,
            ),
        [root, orientation, coverageMap, gamesMap, missingGamesMap, startPath, minGames],
    );

    return { nextGap, biggestGap };
}

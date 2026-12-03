import { useEffect, useRef, useState } from "react";
import { searchPosition, type Opening } from "@/utils/db";
import { computeTreeCoverage } from "@/utils/repertoire";
import type { TreeNode } from "@/utils/treeReducer";

export function useOpenings(fen: string, referenceDb: string | null) {
    const [rawOpenings, setRawOpenings] = useState<Opening[]>([]);
    const [loading, setLoading] = useState(false);

    const currentFenRef = useRef(fen);
    currentFenRef.current = fen;

    useEffect(() => {
        if (!referenceDb) {
            setRawOpenings([]);
            return;
        }

        const queryFen = fen;
        setLoading(true);

        searchPosition(
            {
                path: referenceDb,
                position: { fen: queryFen, type_: "exact" },
            },
            "build-tab",
        )
            .then(([openings]) => {
                if (queryFen !== currentFenRef.current) return;
                setRawOpenings(openings.filter((op) => op.move !== "*"));
                setLoading(false);
            })
            .catch(() => {
                if (queryFen !== currentFenRef.current) return;
                setRawOpenings([]);
                setLoading(false);
            });
    }, [fen, referenceDb]);

    return { rawOpenings, loading };
}

export function useCoverage({
    root,
    orientation,
    referenceDb,
    minGames,
    startPath,
    rootStructureHash,
}: {
    root: TreeNode;
    orientation: "white" | "black";
    referenceDb: string | null;
    minGames: number;
    startPath: number[];
    rootStructureHash: string;
}) {
    const [coverageMap, setCoverageMap] = useState<Map<string, number>>(new Map());
    const [gamesMap, setGamesMap] = useState<Map<string, number>>(new Map());
    const [missingGamesMap, setMissingGamesMap] = useState<Map<string, number>>(new Map());
    const [coverageLoading, setCoverageLoading] = useState(false);

    const startPathKey = startPath.join(",");

    useEffect(() => {
        if (!referenceDb) {
            setCoverageMap(new Map());
            setGamesMap(new Map());
            setMissingGamesMap(new Map());
            setCoverageLoading(false);
            return;
        }
        const controller = new AbortController();
        setCoverageLoading(true);
        computeTreeCoverage(root, orientation, referenceDb, minGames, startPath, controller.signal)
            .then((result) => {
                if (controller.signal.aborted) return;
                setCoverageMap(result.coverageMap);
                setGamesMap(result.gamesMap);
                setMissingGamesMap(result.missingGamesMap);
            })
            .catch((error) => {
                if (!controller.signal.aborted) console.error("Coverage calculation failed", error);
            })
            .finally(() => {
                if (!controller.signal.aborted) setCoverageLoading(false);
            });
        return () => controller.abort();
        // startPath is deliberately keyed on the joined value, not the array
    }, [rootStructureHash, orientation, referenceDb, startPathKey, minGames]);

    return { coverageMap, gamesMap, missingGamesMap, coverageLoading };
}

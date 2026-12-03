import { Alert, Button, Divider, Loader, Paper, Stack, Text } from "@mantine/core";
import { IconFlag, IconInfoCircle, IconPlayerPlay } from "@tabler/icons-react";
import { useAtomValue } from "jotai";
import { useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useStore } from "zustand";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { referenceDbAtom } from "@/state/atoms/databases";
import { coverageMinGamesAtom } from "@/state/atoms/practice";
import { currentTabAtom } from "@/state/atoms/tabs";
import { searchPosition, type Opening } from "@/utils/db";
import { isPrefix } from "@/utils/misc";
import {
  computeTreeCoverage,
  findBiggestGap,
  findNextGap,
  getStats,
  type PositionMove,
} from "@/utils/repertoire";
import { getTreeStructureHash } from "@/utils/treeReducer";
import { MovesView } from "./MovesView/MovesView";
import { TreeStatsBar } from "./MovesView/TreeStatsBar";
import { buildPositionMoves } from "./MovesView/movesHelpers";

function RepertoireInfo() {
  const { t } = useTranslation();
  const store = useContext(TreeStateContext)!;
  const root = useStore(store, (s) => s.root);
  const headers = useStore(store, (s) => s.headers);
  const position = useStore(store, (s) => s.position);
  const currentNode = useStore(store, (s) => s.currentNode());
  const goToMove = useStore(store, (s) => s.goToMove);
  const makeMove = useStore(store, (s) => s.makeMove);
  const makeMoves = useStore(store, (s) => s.makeMoves);
  const setStart = useStore(store, (s) => s.setStart);

  const referenceDb = useAtomValue(referenceDbAtom);
  const currentTab = useAtomValue(currentTabAtom);
  const minGames = useAtomValue(coverageMinGamesAtom);

  const orientation = headers.orientation || "white";

  const stats = useStore(store, getStats);

  const rootStructureHash = useMemo(() => getTreeStructureHash(root), [root]);

  const [rawOpenings, setRawOpenings] = useState<Opening[]>([]);
  const [loading, setLoading] = useState(false);

  const currentFenRef = useRef(currentNode.fen);
  currentFenRef.current = currentNode.fen;

  useEffect(() => {
    if (!referenceDb) {
      setRawOpenings([]);
      return;
    }

    const queryFen = currentNode.fen;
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
  }, [currentNode.fen, referenceDb]);

  const [coverageMap, setCoverageMap] = useState<Map<string, number>>(new Map());
  const [gamesMap, setGamesMap] = useState<Map<string, number>>(new Map());
  const [missingGamesMap, setMissingGamesMap] = useState<Map<string, number>>(new Map());
  const [coverageLoading, setCoverageLoading] = useState(false);

  const startPath = headers.start || [];
  const startPathKey = startPath.join(",");
  const hasStart = headers.start != null && headers.start.length > 0;
  const isBeforeStart =
    hasStart && position.length < startPath.length && isPrefix(position, startPath);
  const isEmptyTree = root.children.length === 0;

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
  }, [rootStructureHash, orientation, referenceDb, startPathKey, minGames]);

  const positionMoves = useMemo(
    () =>
      buildPositionMoves({
        rawOpenings,
        currentNodeChildren: currentNode.children,
        position,
        coverageMap,
      }),
    [rawOpenings, currentNode.children, position, coverageMap],
  );

  const isUserTurn =
    orientation === "white" ? currentNode.halfMoves % 2 === 0 : currentNode.halfMoves % 2 === 1;

  const handleMoveClick = useCallback(
    (move: PositionMove) => {
      if (move.inRepertoire) {
        goToMove([...position, move.childIndex]);
      } else {
        makeMove({ payload: move.san });
      }
    },
    [position, goToMove, makeMove],
  );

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

  if (!currentTab) return null;

  if (!referenceDb) {
    return (
      <Stack p="sm">
        <TreeStatsBar stats={stats} t={t} />
        <Alert icon={<IconInfoCircle />}>{t("Board.Practice.Build.NoRefDb")}</Alert>
      </Stack>
    );
  }

  return (
    <Stack h="100%" p="sm" gap={0} style={{ overflow: "hidden" }}>
      {isBeforeStart && (
        <Paper p="sm" my="sm" withBorder>
          <Stack gap="xs">
            <Text fz="xs" c="dimmed">
              {t("Board.Practice.Build.BeforeStart")}
            </Text>
            <Button
              leftSection={<IconPlayerPlay size={16} />}
              variant="light"
              size="xs"
              onClick={() => goToMove(startPath)}
            >
              {t("Board.Practice.Build.GoToStart")}
            </Button>
          </Stack>
        </Paper>
      )}

      {!hasStart && !isEmptyTree && (
        <Paper p="sm" my="sm" withBorder>
          <Stack gap="xs">
            <Text fz="xs" c="dimmed">
              {t("Board.Practice.MarkStart")}
            </Text>
            <Button
              leftSection={<IconFlag size={16} />}
              variant="light"
              size="xs"
              onClick={() => setStart(position)}
            >
              {t("Board.Practice.Build.SetAsStart")}
            </Button>
          </Stack>
        </Paper>
      )}

      {isEmptyTree && position.length === 0 && (
        <Paper p="sm" my="sm" withBorder>
          <Stack gap="xs">
            <Text fz="sm" fw={600}>
              {t("Board.Practice.Build.Presets")}
            </Text>
            <Text fz="xs" c="dimmed">
              {t("Board.Practice.Build.PresetsDesc")}
            </Text>
            <Stack gap={4}>
              {(orientation === "white"
                ? [
                    {
                      name: "Italian Game",
                      moves: ["e4", "e5", "Nf3", "Nc6", "Bc4"],
                    },
                    {
                      name: "Ruy Lopez",
                      moves: ["e4", "e5", "Nf3", "Nc6", "Bb5"],
                    },
                    { name: "Catalan", moves: ["d4", "Nf6", "c4", "e6", "g3"] },
                  ]
                : [
                    { name: "French Defense", moves: ["e4", "e6", "d4", "d5"] },
                    { name: "King's Indian", moves: ["d4", "Nf6", "c4", "g6"] },
                    {
                      name: "Najdorf",
                      moves: ["e4", "c5", "Nf3", "d6", "d4", "cxd4", "Nxd4", "Nf6", "Nc3", "a6"],
                    },
                  ]
              ).map((preset) => (
                <Button
                  key={preset.name}
                  variant="default"
                  size="xs"
                  justify="start"
                  onClick={() => {
                    makeMoves({ payload: preset.moves });
                    setStart(Array(preset.moves.length).fill(0));
                  }}
                >
                  {preset.name}
                </Button>
              ))}
            </Stack>
          </Stack>
        </Paper>
      )}

      {loading ? (
        <Stack align="center" justify="center" style={{ flex: 1 }} py="xl">
          <Loader size="sm" />
          <Text fz="sm" c="dimmed">
            {t("Board.Practice.Build.Loading")}
          </Text>
        </Stack>
      ) : (
        <MovesView
          isUserTurn={isUserTurn}
          currentNode={currentNode}
          position={position}
          positionMoves={positionMoves}
          coverageMap={coverageMap}
          coverageLoading={coverageLoading}
          root={root}
          nextGap={nextGap}
          biggestGap={biggestGap}
          goToMove={goToMove}
          onMoveClick={handleMoveClick}
          t={t}
          minGames={minGames}
        />
      )}
      <Divider pb="sm" />
      <TreeStatsBar stats={stats} t={t} />
    </Stack>
  );
}

export default RepertoireInfo;

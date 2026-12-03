import { Alert, Divider, Loader, Stack, Text } from "@mantine/core";
import { IconInfoCircle } from "@tabler/icons-react";
import { useAtomValue } from "jotai";
import { useCallback, useContext, useMemo } from "react";
import { useTranslation } from "react-i18next";
import { useStore } from "zustand";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { referenceDbAtom } from "@/state/atoms/databases";
import { coverageMinGamesAtom } from "@/state/atoms/practice";
import { currentTabAtom } from "@/state/atoms/tabs";
import { isPrefix } from "@/utils/misc";
import { findBiggestGap, findNextGap, getStats, type PositionMove } from "@/utils/repertoire";
import { getTreeStructureHash } from "@/utils/treeReducer";
import { MovesView } from "./MovesView/MovesView";
import { TreeStatsBar } from "./MovesView/TreeStatsBar";
import { buildPositionMoves } from "./MovesView/movesHelpers";
import { BeforeStartPaper, MarkStartPaper, PresetsPaper } from "./papers";
import { useCoverage, useOpenings } from "./useRepertoireData";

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

  const orientation = (headers.orientation as "white" | "black" | undefined) || "white";

  const stats = useStore(store, getStats);

  const rootStructureHash = useMemo(() => getTreeStructureHash(root), [root]);

  const { rawOpenings, loading } = useOpenings(currentNode.fen, referenceDb);
  const startPath = headers.start || [];

  const { coverageMap, gamesMap, missingGamesMap, coverageLoading } = useCoverage({
    root,
    orientation,
    referenceDb,
    minGames,
    startPath,
    rootStructureHash,
  });

  const hasStart = headers.start != null && headers.start.length > 0;
  const isBeforeStart =
    hasStart && position.length < startPath.length && isPrefix(position, startPath);
  const isEmptyTree = root.children.length === 0;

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
      {isBeforeStart && <BeforeStartPaper t={t} startPath={startPath} goToMove={goToMove} />}

      {!hasStart && !isEmptyTree && (
        <MarkStartPaper t={t} setStart={setStart} position={position} />
      )}

      {isEmptyTree && position.length === 0 && (
        <PresetsPaper t={t} orientation={orientation} makeMoves={makeMoves} setStart={setStart} />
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

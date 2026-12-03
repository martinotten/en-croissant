import { Alert, Stack } from "@mantine/core";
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
import { getStats, type PositionMove } from "@/utils/repertoire";
import { getTreeStructureHash } from "@/utils/treeReducer";
import { TreeStatsBar } from "./MovesView/TreeStatsBar";
import { buildPositionMoves } from "./MovesView/movesHelpers";
import { RepertoireBody } from "./RepertoireBody";
import { useCoverage, useOpenings } from "./useRepertoireData";
import { useRepertoireGaps } from "./useRepertoireGaps";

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

  const { nextGap, biggestGap } = useRepertoireGaps({
    root,
    position,
    orientation,
    coverageMap,
    gamesMap,
    missingGamesMap,
    minGames,
    startPath,
  });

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
    <RepertoireBody
      t={t}
      stats={stats}
      isBeforeStart={isBeforeStart}
      hasStart={hasStart}
      isEmptyTree={isEmptyTree}
      position={position}
      startPath={startPath}
      orientation={orientation}
      goToMove={goToMove}
      setStart={setStart}
      makeMoves={makeMoves}
      loading={loading}
      isUserTurn={isUserTurn}
      currentNode={currentNode}
      positionMoves={positionMoves}
      coverageMap={coverageMap}
      coverageLoading={coverageLoading}
      root={root}
      nextGap={nextGap}
      biggestGap={biggestGap}
      handleMoveClick={handleMoveClick}
      minGames={minGames}
    />
  );
}

export default RepertoireInfo;

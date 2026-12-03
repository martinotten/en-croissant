import { Divider, Loader, Stack, Text } from "@mantine/core";
import type { useTranslation } from "react-i18next";
import type { PositionMove } from "@/utils/repertoire";
import type { TreeNode } from "@/utils/treeReducer";
import { MovesView } from "./MovesView/MovesView";
import { TreeStatsBar } from "./MovesView/TreeStatsBar";
import { BeforeStartPaper, MarkStartPaper, PresetsPaper } from "./papers";

export function RepertoireBody({
  t,
  stats,
  isBeforeStart,
  hasStart,
  isEmptyTree,
  position,
  startPath,
  orientation,
  goToMove,
  setStart,
  makeMoves,
  loading,
  isUserTurn,
  currentNode,
  positionMoves,
  coverageMap,
  coverageLoading,
  root,
  nextGap,
  biggestGap,
  handleMoveClick,
  minGames,
}: {
  t: ReturnType<typeof useTranslation>["t"];
  stats: { leafs: number; depth: number; total: number };
  isBeforeStart: boolean;
  hasStart: boolean;
  isEmptyTree: boolean;
  position: number[];
  startPath: number[];
  orientation: "white" | "black";
  goToMove: (path: number[]) => void;
  setStart: (start: number[]) => void;
  makeMoves: (args: { payload: string[] }) => void;
  loading: boolean;
  isUserTurn: boolean;
  currentNode: TreeNode;
  positionMoves: PositionMove[];
  coverageMap: Map<string, number>;
  coverageLoading: boolean;
  root: TreeNode;
  nextGap: number[] | null;
  biggestGap: number[] | null;
  handleMoveClick: (move: PositionMove) => void;
  minGames: number;
}) {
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

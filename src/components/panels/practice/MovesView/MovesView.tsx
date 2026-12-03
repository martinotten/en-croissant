import { ScrollArea, Stack, Text } from "@mantine/core";
import { useMemo } from "react";
import type { useTranslation } from "react-i18next";
import type { PositionMove } from "@/utils/repertoire";
import type { TreeNode } from "@/utils/treeReducer";
import { GapPanel } from "./GapPanel";
import { MoveRows } from "./MoveRows";
import { MovesHeader } from "./MovesHeader";
import { buildResponses, gapLabel, splitRelevantRare } from "./movesHelpers";

export function MovesView({
  isUserTurn,
  currentNode,
  position,
  positionMoves,
  coverageMap,
  coverageLoading,
  root,
  nextGap,
  biggestGap,
  goToMove,
  onMoveClick,
  t,
  minGames,
}: {
  isUserTurn: boolean;
  currentNode: TreeNode;
  position: number[];
  positionMoves: PositionMove[];
  coverageMap: Map<string, number>;
  coverageLoading: boolean;
  root: TreeNode;
  nextGap: number[] | null;
  biggestGap: number[] | null;
  goToMove: (path: number[]) => void;
  onMoveClick: (move: PositionMove) => void;
  t: ReturnType<typeof useTranslation>["t"];
  minGames: number;
}) {
  const hasResponses = currentNode.children.length > 0;

  const responsesWithStats = useMemo(
    () =>
      buildResponses({
        currentNodeChildren: currentNode.children,
        positionMoves,
        position,
        coverageMap,
        isUserTurn,
        hasResponses,
      }),
    [currentNode.children, positionMoves, position, coverageMap, isUserTurn, hasResponses],
  );

  const { relevant: relevantMoves, rare: rareMoves } = useMemo(
    () => splitRelevantRare(positionMoves, minGames, isUserTurn),
    [positionMoves, minGames, isUserTurn],
  );

  const nextGapLabel = useMemo(() => gapLabel(root, nextGap), [root, nextGap]);
  const biggestGapLabel = useMemo(() => gapLabel(root, biggestGap), [root, biggestGap]);

  const title = isUserTurn
    ? t("Board.Practice.Build.YourResponse")
    : t("Board.Practice.Build.OpponentMoves");

  if (positionMoves.length === 0 && !hasResponses) {
    return (
      <ScrollArea style={{ flex: 1 }} pt="sm">
        <Stack gap="md">
          <Stack align="center" py="xl">
            <Text c="dimmed" fz="sm">
              {t("Board.Practice.Build.NoMovesFound")}
            </Text>
          </Stack>
          <GapPanel
            nextGap={nextGap}
            biggestGap={biggestGap}
            nextGapLabel={nextGapLabel}
            biggestGapLabel={biggestGapLabel}
            goToMove={goToMove}
            coverageLoading={coverageLoading}
            showSuccess={false}
            t={t}
          />
        </Stack>
      </ScrollArea>
    );
  }

  return (
    <ScrollArea style={{ flex: 1 }} pt="sm">
      <Stack gap="md">
        <Stack gap={0}>
          <MovesHeader
            title={title}
            hasResponses={hasResponses}
            coverageLoading={coverageLoading}
            t={t}
          />
          <MoveRows
            isUserTurn={isUserTurn}
            hasResponses={hasResponses}
            halfMoves={currentNode.halfMoves + 1}
            responses={responsesWithStats}
            positionMoves={positionMoves}
            relevantMoves={relevantMoves}
            rareMoves={rareMoves}
            goToMove={goToMove}
            onMoveClick={onMoveClick}
            minGames={minGames}
            t={t}
          />
        </Stack>
        <GapPanel
          nextGap={nextGap}
          biggestGap={biggestGap}
          nextGapLabel={nextGapLabel}
          biggestGapLabel={biggestGapLabel}
          goToMove={goToMove}
          coverageLoading={coverageLoading}
          showSuccess={
            !nextGap && !biggestGap && (isUserTurn ? hasResponses : positionMoves.length > 0)
          }
          t={t}
        />
      </Stack>
    </ScrollArea>
  );
}

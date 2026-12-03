import { Divider, Group, Stack, Text, UnstyledButton } from "@mantine/core";
import { IconChevronDown, IconChevronRight } from "@tabler/icons-react";
import { useState } from "react";
import type { useTranslation } from "react-i18next";
import type { PositionMove } from "@/utils/repertoire";
import { MoveRow } from "./MoveRow";
import type { ResponseRow } from "./movesHelpers";

function ResponseRows({
  responses,
  goToMove,
  minGames,
}: {
  responses: ResponseRow[];
  goToMove: (path: number[]) => void;
  minGames: number;
}) {
  return (
    <>
      {responses.map((response) => (
        <MoveRow
          key={response.san}
          move={{
            san: response.san,
            games: response.dbGames,
            totalGames: 0,
            frequency: response.dbFrequency,
            white: response.white,
            draw: response.draw,
            black: response.black,
            inRepertoire: true,
            coverage: response.coverage,
            childIndex: 0,
          }}
          halfMoves={response.halfMoves}
          onClick={() => goToMove(response.childPath)}
          dimmed={false}
          showCoverage
          minGames={minGames}
        />
      ))}
    </>
  );
}

function DbMoveRows({
  moves,
  halfMoves,
  onMoveClick,
  dimmed,
  showCoverage,
  minGames,
}: {
  moves: PositionMove[];
  halfMoves: number;
  onMoveClick: (move: PositionMove) => void;
  dimmed: boolean;
  showCoverage: boolean;
  minGames: number;
}) {
  return (
    <>
      {moves.map((move) => (
        <MoveRow
          key={move.san}
          move={move}
          halfMoves={halfMoves}
          onClick={() => onMoveClick(move)}
          dimmed={dimmed}
          showCoverage={showCoverage}
          minGames={minGames}
        />
      ))}
    </>
  );
}

function RareMoveToggle({
  showRare,
  onToggle,
  t,
}: {
  showRare: boolean;
  onToggle: () => void;
  t: ReturnType<typeof useTranslation>["t"];
}) {
  return (
    <UnstyledButton onClick={onToggle} px="xs" py={6} style={{ width: "100%" }}>
      <Group gap="xs" justify="center">
        <Divider style={{ flex: 1 }} />
        <Group gap={4} wrap="nowrap">
          {showRare ? (
            <IconChevronDown size={12} color="var(--mantine-color-dimmed)" />
          ) : (
            <IconChevronRight size={12} color="var(--mantine-color-dimmed)" />
          )}
          <Text fz="xs" c="dimmed">
            {t("Board.Practice.Build.RareMoves")}
          </Text>
        </Group>
        <Divider style={{ flex: 1 }} />
      </Group>
    </UnstyledButton>
  );
}

export function MoveRows({
  isUserTurn,
  hasResponses,
  halfMoves,
  responses,
  positionMoves,
  relevantMoves,
  rareMoves,
  goToMove,
  onMoveClick,
  minGames,
  t,
}: {
  isUserTurn: boolean;
  hasResponses: boolean;
  halfMoves: number;
  responses: ResponseRow[];
  positionMoves: PositionMove[];
  relevantMoves: PositionMove[];
  rareMoves: PositionMove[];
  goToMove: (path: number[]) => void;
  onMoveClick: (move: PositionMove) => void;
  minGames: number;
  t: ReturnType<typeof useTranslation>["t"];
}) {
  const [showRare, setShowRare] = useState(false);

  if (isUserTurn) {
    if (hasResponses) {
      return <ResponseRows responses={responses} goToMove={goToMove} minGames={minGames} />;
    }
    return (
      <DbMoveRows
        moves={positionMoves}
        halfMoves={halfMoves}
        onMoveClick={onMoveClick}
        dimmed={false}
        showCoverage={false}
        minGames={minGames}
      />
    );
  }

  return (
    <>
      <DbMoveRows
        moves={relevantMoves}
        halfMoves={halfMoves}
        onMoveClick={onMoveClick}
        dimmed={false}
        showCoverage
        minGames={minGames}
      />
      {rareMoves.length > 0 && relevantMoves.length > 0 && (
        <RareMoveToggle showRare={showRare} onToggle={() => setShowRare((v) => !v)} t={t} />
      )}
      {(showRare || relevantMoves.length === 0) && rareMoves.length > 0 && (
        <DbMoveRows
          moves={rareMoves}
          halfMoves={halfMoves}
          onMoveClick={onMoveClick}
          dimmed
          showCoverage
          minGames={minGames}
        />
      )}
    </>
  );
}

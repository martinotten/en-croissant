import { Button, Group } from "@mantine/core";
import { useContext } from "react";
import { useTranslation } from "react-i18next";
import { useStore } from "zustand";
import type { Puzzle } from "@/utils/puzzles";
import { TreeStateContext } from "../common/TreeStateContext";
import { isOnLastMove } from "./puzzleSolution";

export default function PuzzleSolutionControls({
  puzzle,
  isPlayingSolution,
  showHint,
  playSolution,
}: {
  puzzle: Puzzle | undefined;
  isPlayingSolution: boolean;
  showHint: () => void;
  playSolution: () => void;
}) {
  const { t } = useTranslation();
  const store = useContext(TreeStateContext)!;
  const currentMove = useStore(store, (s) => s.currentNode().move);

  return (
    <Group grow>
      <Button
        mt="sm"
        variant="light"
        fullWidth
        onClick={showHint}
        disabled={!puzzle || isOnLastMove(puzzle, currentMove) || isPlayingSolution}
      >
        {t("Puzzle.GetAHint")}
      </Button>
      <Button mt="sm" variant="light" fullWidth onClick={playSolution} disabled={!puzzle}>
        {t("Puzzle.ViewSolution")}
      </Button>
    </Group>
  );
}

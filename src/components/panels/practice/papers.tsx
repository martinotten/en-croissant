import { Button, Paper, Stack, Text } from "@mantine/core";
import { IconFlag, IconPlayerPlay } from "@tabler/icons-react";
import type { useTranslation } from "react-i18next";

export type RepertoirePapersProps = {
  t: ReturnType<typeof useTranslation>["t"];
};

export function BeforeStartPaper({
  t,
  startPath,
  goToMove,
}: RepertoirePapersProps & {
  startPath: number[];
  goToMove: (path: number[]) => void;
}) {
  return (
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
  );
}

export function MarkStartPaper({
  t,
  setStart,
  position,
}: RepertoirePapersProps & {
  setStart: (start: number[]) => void;
  position: number[];
}) {
  return (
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
  );
}

type Preset = { name: string; moves: string[] };

const WHITE_PRESETS: Preset[] = [
  { name: "Italian Game", moves: ["e4", "e5", "Nf3", "Nc6", "Bc4"] },
  { name: "Ruy Lopez", moves: ["e4", "e5", "Nf3", "Nc6", "Bb5"] },
  { name: "Catalan", moves: ["d4", "Nf6", "c4", "e6", "g3"] },
];

const BLACK_PRESETS: Preset[] = [
  { name: "French Defense", moves: ["e4", "e6", "d4", "d5"] },
  { name: "King's Indian", moves: ["d4", "Nf6", "c4", "g6"] },
  {
    name: "Najdorf",
    moves: ["e4", "c5", "Nf3", "d6", "d4", "cxd4", "Nxd4", "Nf6", "Nc3", "a6"],
  },
];

export function PresetsPaper({
  t,
  orientation,
  makeMoves,
  setStart,
}: RepertoirePapersProps & {
  orientation: string;
  makeMoves: (args: { payload: string[] }) => void;
  setStart: (start: number[]) => void;
}) {
  const presets = orientation === "white" ? WHITE_PRESETS : BLACK_PRESETS;
  return (
    <Paper p="sm" my="sm" withBorder>
      <Stack gap="xs">
        <Text fz="sm" fw={600}>
          {t("Board.Practice.Build.Presets")}
        </Text>
        <Text fz="xs" c="dimmed">
          {t("Board.Practice.Build.PresetsDesc")}
        </Text>
        <Stack gap={4}>
          {presets.map((preset) => (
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
  );
}

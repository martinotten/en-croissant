import { Box, Group, Progress, Text, ThemeIcon, Tooltip, UnstyledButton } from "@mantine/core";
import { IconCheck } from "@tabler/icons-react";
import { useTranslation } from "react-i18next";
import { roundKeepSum } from "@/utils/format";
import type { PositionMove } from "@/utils/repertoire";
import { formatMoveNotation, getCoverageColor } from "./movesHelpers";
import classes from "./MoveRow.module.css";

export function MoveRow({
  move,
  halfMoves,
  onClick,
  dimmed,
  showCoverage = true,
  minGames,
}: {
  move: PositionMove;
  halfMoves: number;
  onClick: () => void;
  dimmed: boolean;
  showCoverage?: boolean;
  minGames: number;
}) {
  const { t } = useTranslation();
  const notation = formatMoveNotation(halfMoves, move.san);
  const coverageColor = getCoverageColor(move.coverage);
  const pct = move.frequency > 0 ? `${(move.frequency * 100).toFixed(0)}%` : "—";
  const [wPct, dPct, bPct] = roundKeepSum([move.white * 100, move.draw * 100, move.black * 100]);

  return (
    <UnstyledButton
      onClick={onClick}
      py="sm"
      px="xs"
      className={classes.moveRow}
      style={{
        borderBottom: "1px solid var(--mantine-color-dark-5)",
        borderRadius: 0,
        opacity: dimmed ? 0.45 : 1,
      }}
    >
      <Group justify="space-between" wrap="nowrap">
        <Group gap="sm" style={{ flex: 1, minWidth: 0 }}>
          <Text fw={700} fz="sm">
            {notation}
          </Text>
          {move.inRepertoire && (
            <ThemeIcon size="xs" color="green" variant="transparent">
              <IconCheck size={12} />
            </ThemeIcon>
          )}
        </Group>

        <Group gap="xs" wrap="nowrap">
          <Text fz="sm" c="dimmed" w={50} ta="center">
            {pct}
          </Text>
          <Text fz="sm" c="dimmed" w={70} ta="center">
            {move.games > 0 ? move.games.toLocaleString() : "—"}
          </Text>
          <Tooltip label={`${wPct}% / ${dPct}% / ${bPct}%`} position="top" withArrow>
            <Progress.Root size="xl" w={100}>
              <Progress.Section value={wPct} color="white">
                {wPct > 20 && <Progress.Label c="black">{wPct}</Progress.Label>}
              </Progress.Section>
              <Progress.Section value={dPct} color="gray">
                {dPct > 20 && <Progress.Label>{dPct}</Progress.Label>}
              </Progress.Section>
              <Progress.Section value={bPct} color="dark">
                {bPct > 20 && <Progress.Label>{bPct}</Progress.Label>}
              </Progress.Section>
            </Progress.Root>
          </Tooltip>
          {showCoverage && (
            <Box w={100}>
              {dimmed || move.games < minGames ? (
                <Tooltip label={t("Board.Practice.Build.RareTooltip")} withArrow>
                  <Text fz="xs" c="dimmed" ta="center">
                    N/A
                  </Text>
                </Tooltip>
              ) : (
                <Progress
                  value={move.inRepertoire ? Math.max(move.coverage * 100, 3) : 0}
                  color={coverageColor}
                  size="sm"
                  radius="xl"
                />
              )}
            </Box>
          )}
        </Group>
      </Group>
    </UnstyledButton>
  );
}

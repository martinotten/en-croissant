import { Divider, Group, Loader, Paper, Stack, Text, ThemeIcon } from "@mantine/core";
import { IconCheck } from "@tabler/icons-react";
import type { useTranslation } from "react-i18next";
import { GapButton } from "./GapButton";

export function GapPanel({
  nextGap,
  biggestGap,
  nextGapLabel,
  biggestGapLabel,
  goToMove,
  coverageLoading,
  showSuccess,
  t,
}: {
  nextGap: number[] | null;
  biggestGap: number[] | null;
  nextGapLabel: string | null;
  biggestGapLabel: string | null;
  goToMove: (path: number[]) => void;
  coverageLoading: boolean;
  showSuccess: boolean;
  t: ReturnType<typeof useTranslation>["t"];
}) {
  if (coverageLoading) {
    return (
      <>
        <Divider />
        <Group justify="center" py="sm" gap="xs">
          <Loader size={12} />
          <Text fz="xs" c="dimmed">
            {t("Board.Practice.Build.Loading")}
          </Text>
        </Group>
      </>
    );
  }

  return (
    <>
      {(nextGap || biggestGap) && (
        <>
          <Divider />
          <Stack gap={0}>
            {nextGap && (
              <GapButton
                label={t("Board.Practice.Build.NextGap")}
                detail={nextGapLabel}
                onClick={() => goToMove(nextGap)}
              />
            )}
            {biggestGap && (
              <GapButton
                label={t("Board.Practice.Build.BiggestGap")}
                detail={biggestGapLabel}
                onClick={() => goToMove(biggestGap)}
              />
            )}
          </Stack>
        </>
      )}

      {showSuccess && (
        <>
          <Divider />
          <Paper p="sm" withBorder>
            <Group gap="xs" justify="center">
              <ThemeIcon size="sm" color="green" variant="light" radius="xl">
                <IconCheck size={14} />
              </ThemeIcon>
              <Text fz="sm" c="green" fw={500}>
                {t("Board.Practice.Build.NoGapsFound")}
              </Text>
            </Group>
          </Paper>
        </>
      )}
    </>
  );
}

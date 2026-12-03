import { Group, Text } from "@mantine/core";
import type { useTranslation } from "react-i18next";

export function TreeStatsBar({
  stats,
  t,
}: {
  stats: { leafs: number; depth: number; total: number };
  t: ReturnType<typeof useTranslation>["t"];
}) {
  return (
    <Group gap="md">
      <Text fz="xs" c="dimmed">
        {t("Board.Practice.Variations")}: {stats.leafs}
      </Text>
      <Text fz="xs" c="dimmed">
        {t("Board.Practice.MaxDepth")}: {stats.depth}
      </Text>
      <Text fz="xs" c="dimmed">
        {t("Board.Practice.TotalMoves")}: {stats.total}
      </Text>
    </Group>
  );
}

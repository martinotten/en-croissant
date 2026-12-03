import { Group, Text } from "@mantine/core";
import type { RatingSummary as RatingSummaryData } from "./ratingData";
import classes from "../../PersonalCard.module.css";

export type Translate = (key: string) => string;

interface RatingSummaryProps extends RatingSummaryData {
  t: Translate;
}

function RatingSummary({ last, peak, change, t }: RatingSummaryProps) {
  const metrics = [
    {
      label: t("Home.Personal.Latest"),
      value: last ? String(last.player_elo) : "—",
    },
    {
      label: t("Home.Personal.Highest"),
      value: last ? String(peak) : "—",
    },
    {
      label: t("Home.Personal.Change"),
      value: last ? `${change >= 0 ? "+" : ""}${change}` : "—",
    },
  ];
  return (
    <Group gap="md" className={classes.ratingsSummary}>
      {metrics.map((metric) => (
        <Group key={metric.label} gap={6}>
          <Text c="dimmed" size="sm">
            {metric.label}
          </Text>
          <Text size="sm" fw={600}>
            {metric.value}
          </Text>
        </Group>
      ))}
    </Group>
  );
}

export default RatingSummary;

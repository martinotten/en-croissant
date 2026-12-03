import { Group, Loader, Text } from "@mantine/core";
import type { useTranslation } from "react-i18next";

export function MovesHeader({
  title,
  hasResponses,
  coverageLoading,
  t,
}: {
  title: string;
  hasResponses: boolean;
  coverageLoading: boolean;
  t: ReturnType<typeof useTranslation>["t"];
}) {
  return (
    <Group justify="space-between" mb={4} px="xs">
      <Text fz="xs" fw={600} style={{ flex: 1 }}>
        {title}
      </Text>
      <Group gap="xs" wrap="nowrap">
        <Text fz="xs" c="dimmed" w={50} ta="center">
          %
        </Text>
        <Text fz="xs" c="dimmed" w={70} ta="center">
          {t("Common.Games")}
        </Text>
        <Text fz="xs" c="dimmed" w={100} ta="center">
          {t("Board.Practice.Build.Results")}
        </Text>
        {hasResponses && (
          <Group gap={4} w={100} justify="center" wrap="nowrap">
            <Text fz="xs" c="dimmed" ta="center">
              {t("Board.Practice.Build.YourCoverage")}
            </Text>
            {coverageLoading && <Loader size={10} />}
          </Group>
        )}
      </Group>
    </Group>
  );
}

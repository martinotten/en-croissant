import { Group, Stack, Text } from "@mantine/core";
import { IconCloud, IconCpu } from "@tabler/icons-react";
import useSWRImmutable from "swr/immutable";
import { fileExists as engineFileExists } from "@/adapters/tauri/engineCompatibility";
import type { Engine } from "@/utils/engines";
import LocalImage from "../../common/LocalImage";

function EngineName({ engine }: { engine: Engine }) {
  const { data: fileExists, isLoading } = useSWRImmutable(
    ["file-exists", engine.type === "local" ? engine.path : null],
    async ([, path]) => {
      if (path === null) return false;
      if (engine.type !== "local") return true;
      const res = await engineFileExists(path);
      return res.status === "ok";
    },
  );

  const hasError = engine.type === "local" && !isLoading && !fileExists;

  return (
    <Group wrap="nowrap">
      {engine.image ? (
        <LocalImage src={engine.image} alt={engine.name} h="2.5rem" fit="contain" flex={0} />
      ) : engine.type !== "local" ? (
        <IconCloud size="2.5rem" />
      ) : (
        <IconCpu size="2.5rem" />
      )}
      <Stack gap={0}>
        <Text fw="bold" lineClamp={1} c={hasError ? "red" : undefined}>
          {engine.name} {hasError ? "(file missing)" : ""}
        </Text>
        <Text size="xs" c="dimmed" style={{ wordWrap: "break-word" }} lineClamp={1}>
          {engine.type === "local" ? engine.path.split(/\/|\\/).slice(-1)[0] : engine.url}
        </Text>
      </Stack>
    </Group>
  );
}

export default EngineName;

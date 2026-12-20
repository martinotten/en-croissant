import { Alert, Button, Checkbox, Group, Stack, Text } from "@mantine/core";
import { IconFileExport } from "@tabler/icons-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import {
  exportMigrationFile,
  type MigrationExportFileResult,
} from "@/adapters/session/migrationExport";

type ExportStatus =
  | { kind: "error"; message: string }
  | {
      kind: "success";
      path: string;
      result: Extract<MigrationExportFileResult, { status: "exported" }>;
    }
  | null;

export default function MigrationExport() {
  const { t } = useTranslation();
  const [includeSnapshot, setIncludeSnapshot] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [status, setStatus] = useState<ExportStatus>(null);

  async function handleExport() {
    setExporting(true);
    setStatus(null);
    try {
      const result = await exportMigrationFile({ includeSessionSnapshot: includeSnapshot });
      if (result.status === "exported") {
        setStatus({ kind: "success", path: result.path, result });
      }
    } catch (error) {
      setStatus({ kind: "error", message: error instanceof Error ? error.message : String(error) });
    } finally {
      setExporting(false);
    }
  }

  return (
    <Stack gap="xs" maw={480} data-testid="migration-export">
      <Text size="xs" c="dimmed">
        {t("Settings.Privacy.Migration.Private")}
      </Text>
      <Text size="xs" c="dimmed">
        {t("Settings.Privacy.Migration.Credentials")}
      </Text>
      <Checkbox
        checked={includeSnapshot}
        disabled={exporting}
        onChange={(event) => setIncludeSnapshot(event.currentTarget.checked)}
        label={t("Settings.Privacy.Migration.Snapshot")}
        description={t("Settings.Privacy.Migration.Snapshot.Desc")}
        data-testid="migration-export-snapshot"
      />
      <Group gap="sm" align="center">
        <Button
          leftSection={<IconFileExport size="1rem" />}
          loading={exporting}
          onClick={() => void handleExport()}
          data-testid="migration-export-button"
        >
          {exporting
            ? t("Settings.Privacy.Migration.Exporting")
            : t("Settings.Privacy.Migration.Export")}
        </Button>
      </Group>
      {status?.kind === "success" && (
        <Alert color="green" p="xs" role="status">
          <Stack gap={4}>
            <Text size="xs">
              {t("Settings.Privacy.Migration.Success", {
                localCount: status.result.summary.localEntries,
                treeCount: status.result.summary.treeCount,
                path: status.path,
              })}
            </Text>
            {status.result.summary.missingTreeCount > 0 && (
              <Text size="xs" c="yellow.7">
                {t("Settings.Privacy.Migration.Snapshot.Unavailable", {
                  count: status.result.summary.missingTreeCount,
                })}
              </Text>
            )}
          </Stack>
        </Alert>
      )}
      {status?.kind === "error" && (
        <Alert color="red" p="xs" role="alert">
          <Text size="xs">{t("Settings.Privacy.Migration.Failed", { error: status.message })}</Text>
        </Alert>
      )}
    </Stack>
  );
}

import {
  Button,
  Checkbox,
  FileInput,
  Group,
  NumberInput,
  Select,
  SimpleGrid,
  TextInput,
} from "@mantine/core";
import { IconFolder } from "@tabler/icons-react";
import { open } from "@tauri-apps/plugin-dialog";
import { platform } from "@tauri-apps/plugin-os";
import { useTranslation } from "react-i18next";
import { match } from "ts-pattern";
import type { CompleteOption, OptionValue } from "./settingsHelpers";

type SetSetting = (name: string, value: OptionValue, def: OptionValue) => void;

function OptionField({
  option,
  setSetting,
  syzygyPathSeparator,
  t,
}: {
  option: CompleteOption;
  setSetting: SetSetting;
  syzygyPathSeparator: string;
  t: (key: string) => string;
}) {
  return match(option)
    .with({ type: "spin" }, (v) => {
      return (
        <NumberInput
          key={v.value.name}
          label={v.value.name}
          min={Number(v.value.min)}
          max={Number(v.value.max)}
          value={Number(v.value.value)}
          onChange={(e) => setSetting(v.value.name, e, Number(v.value.default))}
        />
      );
    })
    .with({ type: "combo" }, (v) => {
      return (
        <Select
          key={v.value.name}
          label={v.value.name}
          data={v.value.var}
          value={v.value.value as string | null}
          onChange={(e) => setSetting(v.value.name, e, v.value.default)}
        />
      );
    })
    .with({ type: "string" }, (v) => {
      if (v.value.name.toLowerCase() === "syzygypath") {
        return (
          <Group key={v.value.name} align="end" wrap="nowrap">
            <TextInput
              flex={1}
              label={v.value.name}
              placeholder={`/path/to/tb${syzygyPathSeparator}/path/to/tb2`}
              value={(v.value.value as string) || ""}
              onChange={(e) => setSetting(v.value.name, e.currentTarget.value, v.value.default)}
            />
            <Button
              variant="default"
              leftSection={<IconFolder size="1rem" />}
              onClick={async () => {
                const selected = await open({
                  multiple: true,
                  directory: true,
                });
                if (!selected) return;

                const directories = Array.isArray(selected) ? selected : [selected];
                setSetting(v.value.name, directories.join(syzygyPathSeparator), v.value.default);
              }}
            >
              {t("Common.Open")}
            </Button>
          </Group>
        );
      }
      if (v.value.name.toLowerCase().includes("file")) {
        const file = v.value.value
          ? new File([v.value.value as string], v.value.value as string)
          : null;
        return (
          <FileInput
            key={v.value.name}
            clearable
            label={v.value.name}
            value={file}
            onClick={async () => {
              const selected = await open({
                multiple: false,
              });
              if (!selected) return;
              setSetting(v.value.name, selected as string, v.value.default);
            }}
            onChange={(e) => {
              if (e === null) {
                setSetting(v.value.name, null, v.value.default);
              }
            }}
          />
        );
      }
      return (
        <TextInput
          key={v.value.name}
          label={v.value.name}
          value={(v.value.value as string) || ""}
          onChange={(e) => setSetting(v.value.name, e.currentTarget.value, v.value.default)}
        />
      );
    })
    .otherwise(() => null);
}

export default function EngineOptionFields({
  options,
  setSetting,
}: {
  options: CompleteOption[];
  setSetting: SetSetting;
}) {
  const { t } = useTranslation();
  const syzygyPathSeparator = platform() === "windows" ? ";" : ":";

  return (
    <>
      <SimpleGrid cols={2}>
        {options
          .filter((option) => option.type !== "check")
          .map((option) => (
            <OptionField
              key={option.value.name}
              option={option}
              setSetting={setSetting}
              syzygyPathSeparator={syzygyPathSeparator}
              t={t}
            />
          ))}
      </SimpleGrid>
      <SimpleGrid cols={2}>
        {options
          .filter((option) => option.type === "check")
          .map((o) => (
            <Checkbox
              key={o.value.name}
              label={o.value.name}
              checked={!!o.value.value}
              disabled={o.value.name === "UCI_Chess960"}
              onChange={(e) =>
                setSetting(o.value.name, e.currentTarget.checked, o.value.default as boolean)
              }
            />
          ))}
      </SimpleGrid>
    </>
  );
}

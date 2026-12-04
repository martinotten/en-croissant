import {
  ActionIcon,
  Button,
  Center,
  Divider,
  Group,
  NumberInput,
  Paper,
  ScrollArea,
  Stack,
  TextInput,
} from "@mantine/core";
import { useToggle } from "@mantine/hooks";
import { IconCopy, IconPhotoPlus } from "@tabler/icons-react";
import { open } from "@tauri-apps/plugin-dialog";
import { useAtom } from "jotai";
import { useEffect } from "react";
import { useTranslation } from "react-i18next";
import useSWRImmutable from "swr/immutable";
import { getEngineConfig } from "@/adapters/tauri/engineCompatibility";
import { enginesAtom } from "@/state/atoms/engines";
import type { LocalEngine } from "@/utils/engines";
import { unwrap } from "@/utils/unwrap";
import ConfirmModal from "../../common/ConfirmModal";
import GoModeInput from "../../common/GoModeInput";
import LocalImage from "../../common/LocalImage";
import EngineOptionFields from "./EngineOptionFields";
import JSONModal from "./JSONModal";
import {
  applySetting,
  completeOptions,
  mergeMissingSettings,
  resetSettings,
  type OptionValue,
} from "./settingsHelpers";

function EngineSettings({
  selected,
  setSelected,
}: {
  selected: number;
  setSelected: (v: number | null) => void;
}) {
  const { t } = useTranslation();

  const [engines, setEngines] = useAtom(enginesAtom);
  const engine = engines![selected] as LocalEngine;
  const { data: options } = useSWRImmutable(["engine-config", engine.path], async ([, path]) => {
    return unwrap(await getEngineConfig(path));
  });

  function setEngine(newEngine: LocalEngine) {
    setEngines(async (prev) => {
      const copy = [...(await prev)];
      copy[selected] = newEngine;
      return copy;
    });
  }

  useEffect(() => {
    if (!options) return;
    setEngines(async (prev) => {
      const engines = await prev;
      const current = engines[selected] as LocalEngine;
      const settings = mergeMissingSettings(current, options);
      if (settings === (current.settings ?? [])) return engines;
      const copy = [...engines];
      copy[selected] = { ...current, settings };
      return copy;
    });
  }, [options, selected, setEngines]);

  const complete = completeOptions(engine, options);

  function changeImage() {
    open({
      title: "Select image",
    }).then((res) => {
      if (typeof res === "string") {
        setEngine({ ...engine, image: res });
      }
    });
  }

  function setSetting(name: string, value: OptionValue, def: OptionValue) {
    setEngine(applySetting(engine, name, value, def));
  }

  const [deleteModal, toggleDeleteModal] = useToggle();
  const [jsonModal, toggleJSONModal] = useToggle();

  return (
    <ScrollArea h="100%" offsetScrollbars>
      <Stack>
        <Divider variant="dashed" label={t("Common.GeneralSettings")} />
        <Group grow align="start" wrap="nowrap">
          <Stack>
            <Group wrap="nowrap" w="100%">
              <TextInput
                flex={1}
                label={t("Common.Name")}
                value={engine.name}
                onChange={(e) => setEngine({ ...engine, name: e.currentTarget.value })}
              />
              <TextInput
                label={t("Common.Version")}
                w="5rem"
                value={engine.version}
                placeholder="?"
                onChange={(e) => setEngine({ ...engine, version: e.currentTarget.value })}
              />
            </Group>
            <Group grow>
              <NumberInput
                label="ELO"
                value={engine.elo || undefined}
                min={0}
                placeholder={t("Common.Unknown")}
                onChange={(v) =>
                  setEngine({
                    ...engine,
                    elo: typeof v === "number" ? v : undefined,
                  })
                }
              />
            </Group>
          </Stack>
          <Center>
            {engine.image ? (
              <Paper withBorder style={{ cursor: "pointer" }} onClick={changeImage}>
                <LocalImage
                  src={engine.image}
                  alt={engine.name}
                  mah="10rem"
                  maw="100%"
                  fit="contain"
                />
              </Paper>
            ) : (
              <ActionIcon
                size="10rem"
                variant="subtle"
                styles={{
                  root: {
                    border: "1px dashed",
                  },
                }}
                onClick={changeImage}
              >
                <IconPhotoPlus size="2.5rem" />
              </ActionIcon>
            )}
          </Center>
        </Group>
        <Divider variant="dashed" label={t("Engines.Settings.SearchSettings")} />
        <GoModeInput
          goMode={engine.go || null}
          setGoMode={(v) => setEngine({ ...engine, go: v })}
        />

        <Divider variant="dashed" label={t("Engines.Settings.AdvancedSettings")} />
        <EngineOptionFields options={complete} setSetting={setSetting} />

        <Group justify="end">
          <Button variant="default" onClick={() => toggleJSONModal(true)}>
            {t("Engines.Settings.EditJSON")}
          </Button>
          <Button
            variant="default"
            onClick={() =>
              setEngine({
                ...engine,
                settings: options ? resetSettings(options) : undefined,
              })
            }
          >
            {t("Engines.Settings.Reset")}
          </Button>
          <Button
            leftSection={<IconCopy size="1rem" />}
            variant="default"
            onClick={() => {
              const duplicatedEngine: LocalEngine = {
                ...engine,
                id: crypto.randomUUID(),
                name: `${engine.name} (Copy)`,
                settings: engine.settings?.map((setting) => ({ ...setting })),
              };
              setEngines(async (prev) => {
                const copy = [...(await prev)];
                copy.splice(selected + 1, 0, duplicatedEngine);
                return copy;
              });
              setSelected(selected + 1);
            }}
          >
            {t("Common.Duplicate")}
          </Button>
          <Button color="red" onClick={() => toggleDeleteModal()}>
            {t("Common.Remove")}
          </Button>
        </Group>
        <ConfirmModal
          title={t("Engines.Remove.Title")}
          description={t("Engines.Remove.Message")}
          opened={deleteModal}
          onClose={toggleDeleteModal}
          onConfirm={() => {
            setEngines(async (prev) => (await prev).filter((e) => e.id !== engine.id));
            setSelected(null);
            toggleDeleteModal();
          }}
          confirmLabel={t("Common.Remove")}
        />
      </Stack>
      <JSONModal
        key={engine.id}
        opened={jsonModal}
        toggleOpened={toggleJSONModal}
        engine={engine}
        setEngine={(v) =>
          setEngines(async (prev) => {
            const copy = [...(await prev)];
            const hasDuplicateId = copy.some(
              (engine, index) => index !== selected && engine.id === v.id,
            );
            copy[selected] = hasDuplicateId ? { ...v, id: crypto.randomUUID() } : v;
            return copy;
          })
        }
      />
    </ScrollArea>
  );
}

export default EngineSettings;

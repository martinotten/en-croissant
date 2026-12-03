import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { expect, test, vi } from "vitest";
import SettingsPage from "@/components/settings/SettingsPage";
import { keyMapAtom } from "@/state/keybinds";
import { telemetryEnabledAtom } from "@/state/atoms/preferences/app";
import { storedDocumentDirAtom } from "@/state/atoms/directories";
import { click, flush, keydown, render, setInputValue, text, waitFor } from "@/tests/harness";

const open = vi.hoisted(() => vi.fn<(options: unknown) => Promise<string | null>>());
const posthog = vi.hoisted(() => ({
  opt_in_capturing: vi.fn<() => void>(),
  opt_out_capturing: vi.fn<() => void>(),
}));
const changeLanguage = vi.hoisted(() => vi.fn<(language: string) => Promise<void>>());

vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => "macos" }));
vi.mock("@tauri-apps/plugin-dialog", () => ({ open }));
vi.mock("posthog-js", () => ({ default: posthog }));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (key: string) => key,
    i18n: { language: "en-US", changeLanguage },
  }),
}));
vi.mock("@tanstack/react-router", () => ({
  useLoaderData: () => ({
    version: "1.2.3",
    dirs: {
      documentDir: "/docs",
      databasesDir: "/databases",
      enginesDir: "/engines",
      puzzlesDir: "/puzzles",
    },
  }),
}));

function mount() {
  localStorage.clear();
  const store = createStore();
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <SettingsPage />
      </Provider>
    </MantineProvider>,
  );
  return { store, container, search: container.querySelector("input") as HTMLInputElement };
}

test("lists the categories and the version", () => {
  const { container } = mount();

  const visible = text(container);
  expect(visible).toContain("Settings.Board");
  expect(visible).toContain("Settings.Privacy");
  expect(visible).toContain("En Croissant v1.2.3");
});

test("filters settings by keyword and shows which category they belong to", () => {
  const { container, search } = mount();

  setInputValue(search, "volume");

  const visible = text(container);
  expect(visible).toContain("Settings.Sound.Volume");
  expect(visible).toContain("Settings.Sound");
});

test("finds a setting by its id", () => {
  const { container, search } = mount();

  setInputValue(search, "telemetry");

  expect(text(container)).toContain("Settings.Privacy.Telemetry");
});

test("says so when nothing matches", () => {
  const { container, search } = mount();

  setInputValue(search, "zzz");

  expect(text(container)).toContain('No settings found for "zzz"');
});

test("clears the search on escape", () => {
  const { container, search } = mount();
  setInputValue(search, "volume");

  keydown(search, "Escape");

  expect(text(container)).not.toContain("No settings found");
  expect(text(container)).toContain("Settings.Board");
});

test("turns telemetry on and off", () => {
  const { store, search } = mount();
  setInputValue(search, "telemetry");

  const switchInput = () => document.querySelector('input[type="checkbox"]') as HTMLInputElement;
  const initial = store.get(telemetryEnabledAtom);

  click(switchInput());
  expect(store.get(telemetryEnabledAtom)).toBe(!initial);
  expect(initial ? posthog.opt_out_capturing : posthog.opt_in_capturing).toHaveBeenCalledTimes(1);

  click(switchInput());
  expect(store.get(telemetryEnabledAtom)).toBe(initial);
  expect(initial ? posthog.opt_in_capturing : posthog.opt_out_capturing).toHaveBeenCalledTimes(1);
});

function directoryButton(container: HTMLElement, label: string) {
  return [...container.querySelectorAll("button")].find(
    (button) => button.textContent === label,
  ) as HTMLButtonElement;
}

test("shows the fallback directories and stores a picked one", async () => {
  const { store, search, container } = mount();
  setInputValue(search, "files");

  expect(text(container)).toContain("/docs");

  open.mockResolvedValue("/picked");
  click(directoryButton(container, "/docs"));

  await waitFor(() => expect(store.get(storedDocumentDirAtom)).toBe("/picked"));
});

test("ignores a cancelled directory picker", async () => {
  const { store, search, container } = mount();
  setInputValue(search, "files");

  open.mockResolvedValue(null);
  click(directoryButton(container, "/docs"));

  await waitFor(() => expect(open).toHaveBeenCalled());
  await flush();
  expect(store.get(storedDocumentDirAtom)).toBe("");
});

test("resets the key bindings from the keybinds tab", async () => {
  const { store, container } = mount();
  const tab = [...container.querySelectorAll("button")].find(
    (button) => button.textContent === "Settings.Keybinds",
  ) as HTMLButtonElement;

  click(tab);
  store.set(keyMapAtom, {});

  const reset = container.querySelector("button svg.tabler-icon-reload")
    ?.parentElement as HTMLButtonElement;
  click(reset);

  await waitFor(() => expect(Object.keys(store.get(keyMapAtom)).length).toBeGreaterThan(5));
});

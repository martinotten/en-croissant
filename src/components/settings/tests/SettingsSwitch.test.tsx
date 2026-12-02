import { MantineProvider } from "@mantine/core";
import { atom, createStore, Provider } from "jotai";
import { expect, test, vi } from "vitest";
import SettingsSwitch from "@/components/settings/SettingsSwitch";
import { render } from "@/tests/harness";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

function mount(initial: boolean) {
  const toggleAtom = atom(initial);
  const store = createStore();
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <SettingsSwitch atom={toggleAtom} />
      </Provider>
    </MantineProvider>,
  );
  return {
    store,
    toggleAtom,
    container,
    input: container.querySelector("input") as HTMLInputElement,
  };
}

test("shows the translated label for the current state", () => {
  // Mantine renders only the label matching the checked state.
  expect(mount(true).container.textContent).toContain("Common.On");
  expect(mount(false).container.textContent).toContain("Common.Off");
});

test("reflects the atom value", () => {
  expect(mount(true).input.checked).toBe(true);
  expect(mount(false).input.checked).toBe(false);
});

test("writes the new value back to the atom", () => {
  const { store, toggleAtom, input } = mount(false);

  input.click();

  expect(store.get(toggleAtom)).toBe(true);
});

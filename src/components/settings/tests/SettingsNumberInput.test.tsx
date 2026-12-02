import { MantineProvider } from "@mantine/core";
import { atom, createStore, Provider } from "jotai";
import { expect, test } from "vitest";
import SettingsNumberInput from "@/components/settings/SettingsNumberInput";
import { render, setInputValue } from "@/tests/harness";

function mount(initial: number, props: { min: number; max?: number; step?: number } = { min: 1 }) {
  const valueAtom = atom(initial);
  const store = createStore();
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <SettingsNumberInput atom={valueAtom} {...props} />
      </Provider>
    </MantineProvider>,
  );
  return {
    store,
    valueAtom,
    input: container.querySelector('input[type="text"]') as HTMLInputElement,
  };
}

test("shows the current value", () => {
  expect(mount(7).input.value).toBe("7");
});

test("stores a typed value", () => {
  const { store, valueAtom, input } = mount(7);

  setInputValue(input, "12");

  expect(store.get(valueAtom)).toBe(12);
});

test("falls back to the minimum when the field is cleared", () => {
  const { store, valueAtom, input } = mount(7, { min: 3 });

  setInputValue(input, "");

  expect(store.get(valueAtom)).toBe(3);
});

test("renders a decimal number field", () => {
  const { input } = mount(5, { min: 1, max: 9, step: 2 });

  expect(input.getAttribute("inputmode")).toBe("decimal");
  expect(input.getAttribute("type")).toBe("text");
});

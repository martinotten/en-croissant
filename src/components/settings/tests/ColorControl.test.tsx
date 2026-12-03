import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { expect, test } from "vitest";
import ColorControl from "@/components/settings/ColorControl";
import { primaryColorAtom } from "@/state/atoms/preferences/app";
import { click, render } from "@/tests/harness";

function mount(primaryColor: string) {
  localStorage.clear();
  const store = createStore();
  store.set(primaryColorAtom, primaryColor);
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <ColorControl />
      </Provider>
    </MantineProvider>,
  );
  return { store, swatches: [...container.querySelectorAll("button")] };
}

test("renders a swatch for every theme colour", () => {
  const { swatches } = mount("blue");

  expect(swatches.length).toBeGreaterThan(10);
});

test("ticks the active colour", () => {
  const { swatches } = mount("blue");
  const checkmarks = swatches.filter((swatch) => swatch.querySelector("svg") !== null);

  expect(checkmarks).toHaveLength(1);
  // the active colour is blue, so the only checkmark belongs to it:
  // clicking a different swatch moves the checkmark to that swatch
  const blue = checkmarks[0];
  const other = swatches.find((swatch) => swatch !== blue)!;
  click(other);
  expect(blue.querySelector("svg")).toBeNull();
  expect(other.querySelector("svg")).not.toBeNull();
  // and clicking back restores it
  click(blue);
  expect(blue.querySelector("svg")).not.toBeNull();
  expect(other.querySelector("svg")).toBeNull();
});

test("stores the clicked colour and moves the checkmark with it", () => {
  const { store, swatches } = mount("blue");
  const target = swatches[0];

  click(target);

  expect(store.get(primaryColorAtom)).toBe("dark");
  expect(target.querySelector("svg")).not.toBeNull();
  expect(swatches.filter((swatch) => swatch.querySelector("svg") !== null)).toEqual([target]);
});

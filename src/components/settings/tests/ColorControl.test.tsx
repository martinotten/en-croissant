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
});

test("stores the clicked colour", () => {
  const { store, swatches } = mount("blue");
  const target = swatches[0];

  click(target);

  expect(store.get(primaryColorAtom)).not.toBe("blue");
  expect(swatches.some((swatch) => swatch.getAttribute("style")?.includes("cursor: pointer"))).toBe(
    true,
  );
});

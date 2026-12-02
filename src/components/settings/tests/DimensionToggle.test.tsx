import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { expect, test } from "vitest";
import DimensionToggle from "@/components/settings/DimensionToggle";
import { is3dAtom } from "@/state/atoms/preferences/board";
import { click, render } from "@/tests/harness";

function mount(initial3d: boolean) {
  localStorage.clear();
  const store = createStore();
  store.set(is3dAtom, initial3d);
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <DimensionToggle />
      </Provider>
    </MantineProvider>,
  );
  const buttons = [...container.querySelectorAll("button")];
  return { store, buttons };
}

test("switches to 3D", () => {
  const { store, buttons } = mount(false);

  click(buttons[1]);

  expect(store.get(is3dAtom)).toBe(true);
});

test("switches back to 2D", () => {
  const { store, buttons } = mount(true);

  click(buttons[0]);

  expect(store.get(is3dAtom)).toBe(false);
});

test("marks the active dimension as filled", () => {
  const { buttons } = mount(false);
  const [twoD, threeD] = buttons;

  expect(twoD.getAttribute("data-variant")).toBe("filled");
  expect(threeD.getAttribute("data-variant")).toBe("default");
});

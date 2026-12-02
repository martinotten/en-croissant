import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { expect, test } from "vitest";
import FontSizeSlider from "@/components/settings/FontSizeSlider";
import { fontSizeAtom } from "@/state/atoms/preferences/notation";
import { act, keydown, render } from "@/tests/harness";

function mount(initial: number) {
  localStorage.clear();
  const store = createStore();
  store.set(fontSizeAtom, initial);
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <FontSizeSlider />
      </Provider>
    </MantineProvider>,
  );
  // A Mantine slider has no input element: the thumb is the focusable slider.
  const thumb = container.querySelector('[role="slider"]') as HTMLElement;
  return { store, container, thumb };
}

test("starts at the configured font size", () => {
  const { thumb } = mount(120);

  expect(thumb.getAttribute("aria-valuenow")).toBe("120");
  expect(thumb.getAttribute("aria-valuemin")).toBe("50");
  expect(thumb.getAttribute("aria-valuemax")).toBe("200");
});

test("shows the percentage marks", () => {
  const { container } = mount(100);

  for (const mark of ["50%", "100%", "150%", "200%"]) {
    expect(container.textContent).toContain(mark);
  }
});

test("stores the value once the drag ends", () => {
  const { store, thumb } = mount(100);

  keydown(thumb, "ArrowRight");
  keydown(thumb, "ArrowRight");
  act(() => {
    thumb.dispatchEvent(new KeyboardEvent("keyup", { key: "ArrowRight", bubbles: true }));
  });

  expect(store.get(fontSizeAtom)).toBe(120);
});

import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { expect, test, vi } from "vitest";
import VolumeSlider from "@/components/settings/VolumeSlider";
import { soundVolumeAtom } from "@/state/atoms/preferences/sound";
import { act, keydown, render } from "@/tests/harness";

const playSound = vi.hoisted(() => vi.fn<(preview: boolean, sound: boolean) => void>());

vi.mock("@/utils/sound", () => ({ playSound }));

function mount(volume: number) {
  localStorage.clear();
  const store = createStore();
  store.set(soundVolumeAtom, volume);
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <VolumeSlider />
      </Provider>
    </MantineProvider>,
  );
  const thumb = container.querySelector('[role="slider"]') as HTMLElement;
  return { store, container, thumb };
}

test("shows the stored volume as a percentage", () => {
  const { thumb } = mount(0.4);

  expect(thumb.getAttribute("aria-valuenow")).toBe("40");
  expect(thumb.getAttribute("aria-valuemax")).toBe("100");
});

test("renders the mark labels", () => {
  const { container } = mount(0.5);

  for (const mark of ["20%", "50%", "80%"]) {
    expect(container.textContent).toContain(mark);
  }
});

test("stores the volume as a fraction and previews the sound", () => {
  const { store, thumb } = mount(0.4);

  keydown(thumb, "ArrowRight");
  act(() => {
    thumb.dispatchEvent(new KeyboardEvent("keyup", { key: "ArrowRight", bubbles: true }));
  });

  expect(store.get(soundVolumeAtom)).toBeCloseTo(0.41);
  expect(playSound).toHaveBeenCalledWith(false, false);
});

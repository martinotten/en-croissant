import { MantineProvider } from "@mantine/core";
import { createStore, Provider, useAtomValue } from "jotai";
import { expect, test, vi } from "vitest";
import EvalBar from "@/components/boards/EvalBar";
import { currentEvalBarDisplayAtom, currentEvalOpenAtom } from "@/state/atoms/boardView";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { click, render, waitFor } from "@/tests/harness";
import type { Score } from "@/bindings";

const probe = vi.hoisted(() => ({ evalOpen: undefined as boolean | undefined }));

function cpScore(cp: number, wdl: [number, number, number] | null = null): Score {
  return { value: { type: "cp", value: cp }, wdl } as Score;
}

function mateScore(mate: number): Score {
  return { value: { type: "mate", value: mate }, wdl: null } as Score;
}

function mount(
  score: Score | null,
  options: { orientation?: "white" | "black"; display?: "cp" | "wdl" } = {},
) {
  const jotai = createStore();
  jotai.set(tabsAtom, [{ name: "t", value: "t1", type: "new", gameOrigin: { kind: "none" } }]);
  jotai.set(activeTabAtom, "t1");
  if (options.display) jotai.set(currentEvalBarDisplayAtom, options.display);

  function Probe() {
    probe.evalOpen = useAtomValue(currentEvalOpenAtom);
    return null;
  }
  const rendered = render(
    <MantineProvider>
      <Provider store={jotai}>
        <EvalBar score={score} orientation={options.orientation ?? "white"} />
        <Probe />
      </Provider>
    </MantineProvider>,
  );
  return { ...rendered, jotai, probe };
}

function bars(container: HTMLElement): HTMLElement[] {
  // the colored section boxes carry an explicit height percentage
  return Array.from(container.querySelectorAll<HTMLElement>("div[style*='height:']")).filter(
    (el) => {
      const style = el.style;
      return style.height && style.height.endsWith("%") && style.backgroundColor;
    },
  );
}

test("renders nothing when the score is null", () => {
  const { container } = mount(null);

  expect(bars(container)).toHaveLength(0);
});

test("renders cp progress proportional to the win chance", () => {
  const { container } = mount(cpScore(400));

  const heights = bars(container).map((el) => (el as HTMLElement).style.height);
  expect(heights).toHaveLength(2);
  const white = parseFloat(heights[1]);
  const black = parseFloat(heights[0]);
  expect(white + black).toBeCloseTo(100, 1);
  expect(white).toBeGreaterThan(50); // +4 pawns favours white
});

test("mate scores render as a full white bar", () => {
  const { container } = mount(mateScore(3));

  const heights = bars(container).map((el) => (el as HTMLElement).style.height);
  expect(parseFloat(heights[1])).toBe(100);
  expect(parseFloat(heights[0])).toBe(0);
});

test("negative mate renders as a full black bar", () => {
  const { container } = mount(mateScore(-3));

  const heights = bars(container).map((el) => (el as HTMLElement).style.height);
  expect(parseFloat(heights[0])).toBe(100);
  expect(parseFloat(heights[1])).toBe(0);
});

test("renders WDL sections with labels for sections at least 20%", () => {
  const { container } = mount(cpScore(0, [700, 200, 100]), { display: "wdl" });

  const labels = bars(container).map((el) => el.textContent ?? "");
  // order: black, draw, white (orientation white)
  expect(labels[0]).toBe(""); // 10% -> no label
  expect(labels[1]).toBe("20"); // draw 20% -> label
  expect(labels[2]).toBe("70"); // white 70% -> label
});

test("WDL sections reverse for a black orientation", () => {
  const { container } = mount(cpScore(0, [700, 200, 100]), {
    display: "wdl",
    orientation: "black",
  });

  const labels = bars(container).map((el) => el.textContent ?? "");
  expect(labels[0]).toBe("70"); // white section first when black is at the bottom
  expect(labels[2]).toBe(""); // black 10% last
});

test("falls back to cp rendering when display is wdl but the score has no wdl", () => {
  const { container } = mount(cpScore(300), { display: "wdl" });

  const heights = bars(container).map((el) => (el as HTMLElement).style.height);
  expect(heights).toHaveLength(2);
});

test("clicking the bar toggles the display between cp and wdl", async () => {
  const { container, jotai } = mount(cpScore(0, [700, 200, 100]));

  expect(jotai.get(currentEvalBarDisplayAtom)).toBe("cp");
  click(container.querySelector("div[style*='width: 25px']") as HTMLElement);

  await waitFor(() => expect(jotai.get(currentEvalBarDisplayAtom)).toBe("wdl"));
});

test("right-clicking the bar closes the eval", async () => {
  const { container, probe } = mount(cpScore(100));

  expect(probe.evalOpen).toBe(true);
  act_contextMenu(container);

  await waitFor(() => expect(probe.evalOpen).toBe(false));
});

function act_contextMenu(container: HTMLElement) {
  const box = container.querySelector("div[style*='width: 25px']") as HTMLElement;
  box.dispatchEvent(new MouseEvent("contextmenu", { bubbles: true, cancelable: true }));
}

test("negative scores show the magnitude in the black section", () => {
  const { container } = mount(cpScore(-250));

  const texts = bars(container).map((el) => el.textContent ?? "");
  expect(texts.some((t) => t.includes("2.5"))).toBe(true);
});

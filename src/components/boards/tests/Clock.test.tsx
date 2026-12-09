import { MantineProvider } from "@mantine/core";
import { expect, test } from "vitest";
import Clock from "@/components/boards/Clock";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { ms, sec, type Milliseconds, type Seconds } from "@/domain/time/timeControl";
import { createTreeStore } from "@/state/store/tree";
import { defaultTree } from "@/domain/tree/tree";
import { render } from "@/tests/harness";
import { INITIAL_FEN } from "chessops/fen";

function mount(
  options: {
    fen?: string;
    rootClock?: Seconds;
    childClock?: Seconds;
    position?: number[];
    timeControl?: string;
    whiteTime?: Milliseconds;
    blackTime?: Milliseconds;
    color?: "white" | "black";
    turn?: "white" | "black";
  } = {},
) {
  const fen = options.fen ?? INITIAL_FEN;
  const base = defaultTree();
  const child =
    options.childClock !== undefined
      ? { ...base.root, fen, clock: options.childClock, children: [] }
      : undefined;
  const tree = createTreeStore(undefined, {
    ...base,
    root: {
      ...base.root,
      fen,
      clock: options.rootClock,
      children: child ? [child] : [],
    },
    headers: { ...base.headers, fen, time_control: options.timeControl },
    position: options.position ?? [],
  });
  const rendered = render(
    <MantineProvider>
      <TreeStateContext.Provider value={tree}>
        <Clock
          color={options.color ?? "white"}
          turn={options.turn ?? "white"}
          whiteTime={options.whiteTime}
          blackTime={options.blackTime}
        />
      </TreeStateContext.Provider>
    </MantineProvider>,
  );
  return { ...rendered, tree };
}

function paper(container: HTMLElement): HTMLElement {
  const el = container.querySelector(".mantine-Paper-root") as HTMLElement | null;
  if (!el) throw new Error("paper not found");
  return el;
}

test("hides the clock when no clock information is available", () => {
  const { container } = mount();

  expect(paper(container).getAttribute("style")).toContain("visibility: hidden");
});

test("shows the white clock with the stored value", () => {
  const { container } = mount({ rootClock: sec(90), timeControl: "180" });

  expect(paper(container).getAttribute("style")).not.toContain("visibility: hidden");
  expect(container.textContent).toContain("01:30");
});

test("shows the black clock for the black color", () => {
  const { container } = mount({ color: "black", rootClock: sec(65), timeControl: "180" });

  expect(container.textContent).toContain("01:05");
});

test("whiteTime and blackTime props override stored clocks", () => {
  const { container } = mount({
    rootClock: sec(90),
    whiteTime: ms(30_000),
    color: "white",
    timeControl: "180",
  });

  expect(container.textContent).toContain("00:30.0");
});

test("formats under-a-minute clocks with tenths", () => {
  const { container } = mount({ rootClock: sec(45), timeControl: "180" });

  expect(container.textContent).toContain("00:45.0");
});

test("formats hour-scale clocks with an hour prefix", () => {
  const { container } = mount({ rootClock: sec(3661), timeControl: "180" });

  expect(container.textContent).toContain("1:01:01");
});

test("uses the child node clock for the player to move after a move", () => {
  // position [0]: white moved, black to move; blackSeconds = child.clock
  const { container } = mount({
    rootClock: sec(120),
    childClock: sec(33),
    position: [0],
    timeControl: "180",
    color: "black",
    turn: "black",
  });

  expect(container.textContent).toContain("00:33.0");
});

test("renders the progress bar with the stored progress", () => {
  const { container } = mount({ rootClock: sec(45), timeControl: "180" });

  const bar = container.querySelector('[role="progressbar"]') as HTMLElement;
  // 45s / 180s = 25%
  expect(bar.getAttribute("aria-valuenow")).toBe("25");
});

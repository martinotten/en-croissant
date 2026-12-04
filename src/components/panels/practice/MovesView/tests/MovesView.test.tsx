import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import { MovesView } from "../MovesView";
import { click, render, text } from "@/tests/harness";
import type { PositionMove } from "@/utils/repertoire";
import type { TreeNode } from "@/utils/treeReducer";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

// An identity stub stands in for i18next's branded TFunction.
const t = ((key: string) => key) as unknown as Parameters<typeof MovesView>[0]["t"];

function node(san: string | null, halfMoves = 0, children: TreeNode[] = []): TreeNode {
  return {
    fen: "fen",
    move: null,
    san,
    children,
    score: null,
    depth: null,
    halfMoves,
    shapes: [],
    annotations: [],
    comment: "",
  };
}

function move(overrides: Partial<PositionMove> = {}): PositionMove {
  return {
    san: "e4",
    games: 10,
    totalGames: 10,
    frequency: 1,
    white: 0.6,
    draw: 0.2,
    black: 0.2,
    inRepertoire: true,
    coverage: 0.5,
    childIndex: 0,
    ...overrides,
  };
}

function mount(ui: React.ReactElement) {
  return render(<MantineProvider>{ui}</MantineProvider>).container;
}

function baseProps(overrides: Record<string, unknown> = {}) {
  return {
    isUserTurn: false,
    currentNode: node(null, 0),
    position: [],
    positionMoves: [],
    coverageMap: new Map<string, number>(),
    coverageLoading: false,
    root: node(null, 0),
    nextGap: null,
    biggestGap: null,
    goToMove: vi.fn<(path: number[]) => void>(),
    onMoveClick: vi.fn<(move: PositionMove) => void>(),
    t,
    minGames: 5,
    ...overrides,
  };
}

test("empty state shows NoMovesFound and the loading state", () => {
  const container = mount(<MovesView {...baseProps({ coverageLoading: true })} />);

  expect(text(container)).toContain("Board.Practice.Build.NoMovesFound");
  expect(text(container)).toContain("Board.Practice.Build.Loading");
});

test("normal state renders headers and rows", () => {
  const currentNode = node(null, 0, [node("e5", 2)]);
  const container = mount(
    <MovesView
      {...baseProps({
        currentNode,
        positionMoves: [move()],
        nextGap: [0],
        root: node(null, 0, [node("e4", 1)]),
      })}
    />,
  );

  const visible = text(container);
  expect(visible).toContain("Board.Practice.Build.OpponentMoves");
  expect(visible).toContain("%");
  expect(visible).toContain("Common.Games");
  expect(visible).toContain("Board.Practice.Build.Results");
  expect(visible).toContain("Board.Practice.Build.YourCoverage");
  expect(visible).toContain("1. e4");
});

test("user turn with responses renders YourCoverage and response rows", () => {
  const currentNode = node(null, 0, [node("e4", 1)]);
  const container = mount(<MovesView {...baseProps({ isUserTurn: true, currentNode })} />);

  const visible = text(container);
  expect(visible).toContain("Board.Practice.Build.YourResponse");
  expect(visible).toContain("Board.Practice.Build.YourCoverage");
  expect(visible).toContain("1. e4");
});

test("rare toggle reveals rare rows", () => {
  const container = mount(
    <MovesView
      {...baseProps({
        positionMoves: [
          move({ san: "e4", games: 10 }),
          move({ san: "d4", games: 2, frequency: 0.2 }),
        ],
      })}
    />,
  );

  // Rare row hidden initially.
  expect(text(container)).not.toContain("d4");

  const toggle = [...container.querySelectorAll("button")].find((b) =>
    b.textContent?.includes("Board.Practice.Build.RareMoves"),
  );
  expect(toggle).toBeTruthy();
  click(toggle!);
  expect(text(container)).toContain("d4");

  click(toggle!);
  expect(text(container)).not.toContain("d4");
});

test("gap buttons render labels and jump on click", () => {
  const root = node(null, 0, [node("e4", 1, [node("e5", 2)])]);
  const goToMove = vi.fn<(path: number[]) => void>();
  const container = mount(
    <MovesView
      {...baseProps({
        positionMoves: [move()],
        root,
        nextGap: [0],
        biggestGap: [0, 0],
        goToMove,
      })}
    />,
  );

  const visible = text(container);
  expect(visible).toContain("Board.Practice.Build.NextGap");
  expect(visible).toContain("1. e4");
  expect(visible).toContain("Board.Practice.Build.BiggestGap");
  expect(visible).toContain("1... e5");

  const nextButton = [...container.querySelectorAll("button")].find((b) =>
    b.textContent?.includes("Board.Practice.Build.NextGap"),
  );
  click(nextButton!);
  expect(goToMove).toHaveBeenCalledWith([0]);
});

test("success paper shows when there are no gaps", () => {
  const container = mount(<MovesView {...baseProps({ positionMoves: [move()] })} />);

  expect(text(container)).toContain("Board.Practice.Build.NoGapsFound");
});

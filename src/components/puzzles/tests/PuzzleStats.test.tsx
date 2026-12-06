import { MantineProvider } from "@mantine/core";
import { Provider, createStore } from "jotai";
import { describe, expect, it } from "vitest";
import PuzzleStats, { computePuzzleSessionTotals } from "../PuzzleStats";
import { hidePuzzleRatingAtom, trackPuzzleTimeAtom } from "@/state/atoms/puzzles";
import type { Puzzle } from "@/utils/puzzles";
import { render, text } from "@/tests/harness";

function puzzle(overrides: Partial<Puzzle> = {}): Puzzle {
  return {
    id: 1,
    fen: "fen",
    moves: [],
    rating: 1500,
    rating_deviation: 50,
    popularity: 10,
    nb_plays: 5,
    completion: "incomplete",
    ...overrides,
  };
}

describe("computePuzzleSessionTotals", () => {
  it("returns nulls and zeros for an empty or untouched session", () => {
    expect(computePuzzleSessionTotals([])).toEqual({
      won: 0,
      lost: 0,
      totalCompleted: 0,
      accuracy: null,
      currentStreak: 0,
      avgTimeSeconds: 0,
    });
    expect(computePuzzleSessionTotals([puzzle()]).accuracy).toBeNull();
  });

  it("counts wins, losses and the accuracy between them", () => {
    const totals = computePuzzleSessionTotals([
      puzzle({ completion: "correct" }),
      puzzle({ completion: "correct" }),
      puzzle({ completion: "incorrect" }),
      puzzle({ completion: "incomplete" }),
    ]);
    expect(totals.won).toBe(2);
    expect(totals.lost).toBe(1);
    expect(totals.totalCompleted).toBe(3);
    expect(totals.accuracy).toBe(67);
  });

  it("counts the trailing correct streak, stopping at the first miss", () => {
    expect(
      computePuzzleSessionTotals([
        puzzle({ completion: "correct" }),
        puzzle({ completion: "incorrect" }),
        puzzle({ completion: "correct" }),
        puzzle({ completion: "correct" }),
      ]).currentStreak,
    ).toBe(2);
  });

  it("lets an incomplete outcome neither extend nor break the streak", () => {
    expect(
      computePuzzleSessionTotals([
        puzzle({ completion: "correct" }),
        puzzle({ completion: "incomplete" }),
        puzzle({ completion: "correct" }),
      ]).currentStreak,
    ).toBe(2);
  });

  it("averages the time of won puzzles only, in seconds", () => {
    const totals = computePuzzleSessionTotals([
      puzzle({ completion: "correct", timeSpent: 4000 }),
      puzzle({ completion: "correct", timeSpent: 6000 }),
      puzzle({ completion: "incorrect", timeSpent: 99000 }),
    ]);
    expect(totals.avgTimeSeconds).toBe(5);
  });

  it("treats a missing timeSpent as zero", () => {
    expect(computePuzzleSessionTotals([puzzle({ completion: "correct" })]).avgTimeSeconds).toBe(0);
  });
});

function mount(
  props: {
    puzzle?: Puzzle;
    puzzles?: Puzzle[];
    elapsedTime?: number;
    hide?: boolean;
    track?: boolean;
  } = {},
) {
  const store = createStore();
  store.set(hidePuzzleRatingAtom, props.hide ?? false);
  store.set(trackPuzzleTimeAtom, props.track ?? true);
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <PuzzleStats
          puzzle={props.puzzle}
          puzzles={props.puzzles ?? []}
          elapsedTime={props.elapsedTime ?? 0}
        />
      </Provider>
    </MantineProvider>,
  );
  return { container };
}

describe("PuzzleStats", () => {
  it("shows the rating of a finished puzzle", () => {
    const { container } = mount({ puzzle: puzzle({ rating: 1500, completion: "correct" }) });
    const label = text(container);
    expect(label).toContain("Puzzle.Rating");
    expect(label).toContain("1500");
  });

  it("hides the rating of an incomplete puzzle when asked", () => {
    const { container } = mount({
      puzzle: puzzle({ rating: 1500, completion: "incomplete" }),
      hide: true,
    });
    const label = text(container);
    expect(label).toContain("?");
    expect(label).not.toContain("1500");
  });

  it("shows a dash when the rating is falsy", () => {
    const { container } = mount({ puzzle: puzzle({ rating: 0, completion: "correct" }) });
    expect(text(container)).toContain("-");
  });

  it("shows the elapsed time and average time while tracking", () => {
    const { container } = mount({
      elapsedTime: 65500,
      puzzles: [puzzle({ completion: "correct", timeSpent: 5000 })],
    });
    const label = text(container);
    expect(label).toContain("Puzzle.Time");
    expect(label).toContain("1:05.5");
    expect(label).toContain("Puzzle.AvgTime");
    expect(label).toContain("5.0s");
  });

  it("hides the time cards when not tracking", () => {
    const { container } = mount({
      elapsedTime: 65500,
      track: false,
      puzzles: [puzzle({ completion: "correct", timeSpent: 5000 })],
    });
    const label = text(container);
    expect(label).not.toContain("Puzzle.Time");
    expect(label).not.toContain("Puzzle.AvgTime");
  });

  it("shows the session accuracy as a percentage", () => {
    const { container } = mount({
      puzzles: [puzzle({ completion: "correct" }), puzzle({ completion: "incorrect" })],
    });
    const label = text(container);
    expect(label).toContain("Puzzle.Accuracy");
    expect(label).toContain("50%");
  });

  it("renders a badge per theme of a finished puzzle", () => {
    const { container } = mount({
      puzzle: puzzle({ completion: "correct", themes: ["fork", "pin"] }),
    });
    const label = text(container);
    expect(label).toContain("Fork");
    expect(label).toContain("Pin");
  });

  it("omits themes for an incomplete puzzle", () => {
    const { container } = mount({
      puzzle: puzzle({ completion: "incomplete", themes: ["fork"] }),
    });
    expect(text(container)).not.toContain("Fork");
  });
});

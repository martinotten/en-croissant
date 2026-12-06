import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import PracticePanel from "../PracticePanel";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { practiceStateAtom } from "@/state/atoms/practice";
import { createTreeStore } from "@/state/store/tree";
import { render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  getStats: vi.fn<() => { total: number; due: number; unseen: number; nextDue: number | null }>(),
}));

vi.mock("@/components/files/opening", () => ({
  buildFromTree: vi.fn<() => unknown[]>(() => []),
  getCardForReview: vi.fn<() => unknown>(() => null),
  getStats: mocks.getStats,
  syncDeck: vi.fn<() => { positions: unknown[]; added: number; removed: number }>(() => ({
    positions: [],
    added: 0,
    removed: 0,
  })),
  updateCardPerformance: vi.fn<(...args: unknown[]) => void>(),
}));
vi.mock("@/state/atoms/practice", async () => {
  const { atom } = await import("jotai");
  return {
    currentPracticeTabAtom: atom("train"),
    deckAtomFamily: () => atom({ positions: [] as unknown[], logs: [] }),
    practiceAutoDifficultyAtom: atom("none"),
    practiceCardStartTimeAtom: atom(0),
    practiceSessionStatsAtom: atom({
      mode: "anki",
      remainingPositions: [],
      correct: 0,
      incorrect: 0,
      streak: 0,
      bestStreak: 0,
    }),
    practiceStateAtom: atom({ phase: "idle" }),
  };
});
vi.mock("@/state/atoms/boardView", async () => {
  const { atom } = await import("jotai");
  return { currentEvalOpenAtom: atom(true) };
});
vi.mock("@/state/atoms/notationView", async () => {
  const { atom } = await import("jotai");
  return { currentInvisibleAtom: atom(false), currentShowCommentsAtom: atom(true) };
});
vi.mock("@/state/atoms/tabs", async () => {
  const { atom } = await import("jotai");
  return { currentTabAtom: atom({ value: "board" }) };
});
vi.mock("@/utils/tabs", () => ({
  getTabFile: () => undefined,
  getTabGameNumber: () => 0,
}));
vi.mock("react-hotkeys-hook", () => ({
  useHotkeys: vi.fn<(keys: string, handler: unknown, options?: unknown) => void>(),
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (k: string) => k }) }));

const { stub } = vi.hoisted(() => ({
  stub: (testId: string) => () => <div data-testid={testId} />,
}));
vi.mock("../PracticeSessionPanels", () => ({
  AllPracticedPanel: stub("all-practiced-panel"),
  DeckSyncAlert: stub("deck-sync-alert"),
  IncorrectPanel: stub("incorrect-panel"),
  NoPositionsAlert: stub("no-positions-alert"),
  QualityRatingPanel: stub("quality-rating-panel"),
  StartPracticeButton: stub("start-practice-button"),
  WaitingPanel: stub("waiting-panel"),
}));
vi.mock("../PracticeStats", () => ({
  DeckStats: stub("deck-stats"),
  PracticeProgress: stub("practice-progress"),
  SessionStats: stub("session-stats"),
}));
vi.mock("../PracticeModals", () => ({
  LogsModal: stub("logs-modal"),
  PositionsModal: stub("positions-modal"),
}));
vi.mock("../RepertoireInfo", () => ({ default: stub("repertoire-info") }));
vi.mock("@/components/common/ConfirmModal", () => ({ default: stub("confirm-modal") }));

function mount(
  stats: { total: number; due: number; unseen: number; nextDue: number | null },
  practiceState: Record<string, unknown> = { phase: "idle" },
) {
  mocks.getStats.mockReturnValue(stats);
  const store = createStore();
  store.set(practiceStateAtom as never, practiceState);
  const treeStore = createTreeStore();
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <TreeStateContext.Provider value={treeStore}>
          <PracticePanel />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );
  return { container };
}

beforeEach(() => {
  mocks.getStats.mockReset();
});

describe("PracticePanel", () => {
  it("warns about an empty deck and shows the train/build tabs", () => {
    const { container } = mount({ total: 0, due: 0, unseen: 0, nextDue: null });
    expect(container.querySelector('[data-testid="no-positions-alert"]')).not.toBeNull();
    const label = text(container);
    expect(label).toContain("Board.Practice.Train");
    expect(label).toContain("Board.Practice.Build");
  });

  it("offers to start a session when cards are due", () => {
    const { container } = mount({ total: 5, due: 3, unseen: 2, nextDue: null });
    expect(container.querySelector('[data-testid="practice-progress"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="deck-stats"]')).not.toBeNull();
    // Both the anki and the full-repertoire start buttons render.
    expect(container.querySelectorAll('[data-testid="start-practice-button"]')).toHaveLength(2);
    expect(container.querySelector('[data-testid="no-positions-alert"]')).toBeNull();
  });

  it("shows the all-practiced panel when nothing is due", () => {
    const { container } = mount({ total: 5, due: 0, unseen: 0, nextDue: null });
    expect(container.querySelector('[data-testid="all-practiced-panel"]')).not.toBeNull();
    // The full-repertoire button always renders; only the anki one is replaced.
    expect(container.querySelectorAll('[data-testid="start-practice-button"]')).toHaveLength(1);
  });

  it("renders the repertoire info on the build tab", () => {
    const { container } = mount({ total: 0, due: 0, unseen: 0, nextDue: null });
    // The build panel is always mounted (Tabs keeps panels); RepertoireInfo is there.
    expect(container.querySelector('[data-testid="repertoire-info"]')).not.toBeNull();
  });

  it("shows the waiting panel during a session", () => {
    const { container } = mount(
      { total: 5, due: 0, unseen: 0, nextDue: null },
      { phase: "waiting", currentFen: "F" },
    );
    expect(container.querySelector('[data-testid="waiting-panel"]')).not.toBeNull();
  });

  it("shows the incorrect panel after a miss", () => {
    const { container } = mount(
      { total: 5, due: 0, unseen: 0, nextDue: null },
      { phase: "incorrect", answer: "d4" },
    );
    expect(container.querySelector('[data-testid="incorrect-panel"]')).not.toBeNull();
  });
});

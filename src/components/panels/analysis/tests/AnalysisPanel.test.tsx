import { MantineProvider } from "@mantine/core";
import { createStore, Provider, type WritableAtom } from "jotai";
import { describe, expect, it, vi } from "vitest";
import AnalysisPanel from "../AnalysisPanel";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { createTreeStore } from "@/state/store/tree";
import type { Engine } from "@/utils/engines";
import { click, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({ navigate: vi.fn<(opts: { to: string }) => void>() }));

vi.mock("@tanstack/react-router", () => ({ useNavigate: () => mocks.navigate }));
vi.mock("@/state/atoms/engines", async () => {
  const { atom } = await import("jotai");
  return { enginesAtom: atom<Engine[]>([]) };
});
vi.mock("@/state/atoms/engineAnalysis", async () => {
  const { atom } = await import("jotai");
  // A stable empty-moves atom: every EngineSummary then has no eval and shows "???".
  const moves = atom(new Map<string, unknown[]>());
  return {
    allEnabledAtom: atom(false),
    enableAllAtom: atom(false),
    engineMovesFamily: () => moves,
  };
});
vi.mock("@/state/atoms/boardView", async () => {
  const { atom } = await import("jotai");
  return { currentAnalysisTabAtom: atom("engines"), currentExpandedEnginesAtom: atom(null) };
});
vi.mock("@/state/atoms/tabs", async () => {
  const { atom } = await import("jotai");
  return { activeTabAtom: atom("board") };
});
vi.mock("../BestMoves", () => ({ default: () => <div data-testid="best-moves" /> }));
vi.mock("../EngineSelection", () => ({ default: () => <div data-testid="engine-selection" /> }));
vi.mock("../LogsPanel", () => ({ default: () => <div data-testid="logs-panel" /> }));
vi.mock("../ReportPanel", () => ({ default: () => <div data-testid="report-panel" /> }));
vi.mock("../ScoreBubble", () => ({ default: () => <div data-testid="score-bubble" /> }));
vi.mock("../TablebaseInfo", () => ({ default: () => <div data-testid="tablebase-info" /> }));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (k: string) => k }) }));

const engine = (id: string, name: string): Engine =>
  ({ type: "local", id, name, version: "1", path: "/x", loaded: true }) as Engine;

async function mount(engines: Engine[]) {
  const enginesModule = await import("@/state/atoms/engines");
  const store = createStore();
  store.set(
    enginesModule.enginesAtom as unknown as WritableAtom<Engine[], [Engine[]], void>,
    engines,
  );
  const treeStore = createTreeStore();
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <TreeStateContext.Provider value={treeStore}>
          <AnalysisPanel />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );
  return { container };
}

describe("AnalysisPanel", () => {
  it("renders the engines, report and logs tabs plus the manage-engines action", async () => {
    const { container } = await mount([]);
    const label = text(container);
    expect(label).toContain("Board.Analysis.Engines");
    expect(label).toContain("Board.Analysis.Report");
    expect(label).toContain("Board.Analysis.Logs");
    expect(label).toContain("Board.Analysis.ManageEngines");
  });

  it("navigates to the engines page from the manage button", async () => {
    const { container } = await mount([]);
    const button = [...container.querySelectorAll("button")].find((b) =>
      b.textContent?.includes("Board.Analysis.ManageEngines"),
    ) as HTMLButtonElement;
    click(button);
    expect(mocks.navigate).toHaveBeenCalledWith({ to: "/engines" });
  });

  it("shows a comparison paper when more than one engine is loaded", async () => {
    const { container } = await mount([engine("e1", "Stockfish"), engine("e2", "Obscure")]);
    const label = text(container);
    // Each loaded engine gets an EngineSummary (name + a "???" placeholder eval).
    expect(label).toContain("Stockfish");
    expect(label).toContain("Obscure");
    expect(label).toContain("???");
    expect(container.querySelectorAll('[data-testid="best-moves"]')).toHaveLength(2);
  });

  it("collapses to a single engine summary list when only one is loaded", async () => {
    const { container } = await mount([engine("e1", "Stockfish")]);
    // No comparison paper (needs > 1), but the engine's BestMoves still renders.
    expect(container.querySelectorAll('[data-testid="best-moves"]')).toHaveLength(1);
  });
});

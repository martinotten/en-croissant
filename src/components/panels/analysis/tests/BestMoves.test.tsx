import { Accordion, MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import BestMoves from "../BestMoves";
import type { Engine } from "@/utils/engines";
import { render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  useEngineSettings: vi.fn<() => { settings: unknown; setSettings: unknown }>(),
  usePositionAnalysis: vi.fn<() => Record<string, unknown>>(),
  movesMap: new Map<string, unknown[]>(),
}));

vi.mock("../useEngineSettings", () => ({ useEngineSettings: mocks.useEngineSettings }));
vi.mock("../usePositionAnalysis", () => ({ usePositionAnalysis: mocks.usePositionAnalysis }));

vi.mock("@/state/atoms/engineAnalysis", async () => {
  const { atom } = await import("jotai");
  // A stable atom over a test-controlled map: empty means "no variations yet".
  const moves = atom(mocks.movesMap);
  const progress = atom(0);
  return { engineMovesFamily: () => moves, engineProgressFamily: () => progress };
});
vi.mock("@/state/atoms/boardView", async () => {
  const { atom } = await import("jotai");
  return { currentThreatAtom: atom(false), currentDetachedEngineAtom: atom(null) };
});
vi.mock("@/state/atoms/tabs", async () => {
  const { atom } = await import("jotai");
  return { activeTabAtom: atom("board") };
});

vi.mock("../EngineSettingsForm", () => ({
  default: () => <div data-testid="engine-settings-form" />,
}));
vi.mock("../BestMovesTable", () => ({
  BestMovesTable: () => <div data-testid="best-moves-table" />,
}));
vi.mock("../BestMovesToolbar", () => ({
  BestMovesActions: () => <div data-testid="best-moves-actions" />,
  engineColor: () => "red",
  PlayPauseButton: () => <div data-testid="play-pause" />,
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (k: string) => k }) }));

const engine: Engine = {
  type: "local",
  id: "e1",
  name: "Stockfish",
  version: "1",
  path: "/x",
} as Engine;

function mount() {
  const store = createStore();
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        {/* BestMoves renders Accordion.Control/Panel, which need the Item context
            that AnalysisPanel normally supplies. */}
        <Accordion>
          <Accordion.Item value="e1">
            <BestMoves
              id={0}
              engine={engine}
              fen="F"
              moves={[]}
              halfMoves={0}
              orientation="white"
            />
          </Accordion.Item>
        </Accordion>
      </Provider>
    </MantineProvider>,
  );
  return { container };
}

beforeEach(() => {
  mocks.movesMap.clear();
  mocks.useEngineSettings.mockReturnValue({
    settings: { enabled: true, settings: [{ name: "MultiPV", value: 2 }] },
    setSettings: vi.fn<() => void>(),
  });
  mocks.usePositionAnalysis.mockReturnValue({
    isGameOver: false,
    effectiveThreat: 0,
    finalFen: "F",
    searchingFen: "F",
    searchingMoves: [],
    error: undefined,
  });
});

describe("BestMoves", () => {
  it("renders the engine header and its toolbar and table", () => {
    const { container } = mount();
    const label = text(container);
    expect(label).toContain("Stockfish");
    expect(container.querySelector('[data-testid="play-pause"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="best-moves-actions"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="best-moves-table"]')).not.toBeNull();
  });

  it("shows a loading status until the engine reports variations", () => {
    const { container } = mount();
    expect(text(container)).toContain("Common.Loading");
  });

  it("shows the engine speed and per-line stats once it reports a best move", () => {
    // The key is `${searchingFen}:${searchingMoves.join(",")}` === "F:".
    mocks.movesMap.set("F:", [
      { score: { value: { type: "cp", value: 50 }, wdl: null }, depth: 20, nodes: 1000, nps: 5000 },
    ]);
    const { container } = mount();
    const label = text(container);
    // EngineStats renders the Eval/Depth/Nodes line; EngineStatus the n/s speed.
    expect(label).toContain("Eval");
    expect(label).toContain("Depth");
    expect(label).toContain("Nodes");
    expect(label).toContain("n/s");
    expect(label).not.toContain("Common.Loading");
  });

  it("hides the status once the game is over", () => {
    mocks.usePositionAnalysis.mockReturnValue({
      isGameOver: true,
      effectiveThreat: 0,
      finalFen: "F",
      searchingFen: "F",
      searchingMoves: [],
      error: undefined,
    });
    const { container } = mount();
    expect(text(container)).not.toContain("Common.Loading");
  });

  it("hides the status when the analysis errored", () => {
    mocks.usePositionAnalysis.mockReturnValue({
      isGameOver: false,
      effectiveThreat: 0,
      finalFen: "F",
      searchingFen: "F",
      searchingMoves: [],
      error: "db gone",
    });
    const { container } = mount();
    expect(text(container)).not.toContain("Common.Loading");
  });

  it("hides the status when the engine is disabled", () => {
    mocks.useEngineSettings.mockReturnValue({
      settings: { enabled: false, settings: [] },
      setSettings: vi.fn<() => void>(),
    });
    const { container } = mount();
    expect(text(container)).not.toContain("Common.Loading");
  });
});

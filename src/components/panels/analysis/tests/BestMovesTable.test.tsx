import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import { BestMovesTable } from "@/components/panels/analysis/BestMovesTable";
import { render, text } from "@/tests/harness";

vi.mock("@/components/panels/analysis/AnalysisRow", () => ({
  default: ({
    engine,
    moves,
    fen,
    threat,
    orientation,
    halfMoves,
  }: {
    engine: string;
    moves: string[];
    fen: string;
    threat: boolean;
    orientation: string;
    halfMoves: number;
  }) => (
    <tr>
      <td>{`row:${engine}:${moves.join(",")}:${halfMoves}:${orientation}`}</td>
      <td>{`fen:${fen}`}</td>
      <td>{threat ? "threat:yes" : "threat:no"}</td>
    </tr>
  ),
}));

type TableProps = Parameters<typeof BestMovesTable>[0];

const baseProps: TableProps = {
  error: null,
  isGameOver: false,
  engineVariations: undefined,
  enabled: true,
  multiPv: 3,
  finalFen: "8/8/8/8/8/8/8/K6k w - - 0 1",
  effectiveThreat: false,
  halfMoves: 4,
  orientation: "white" as const,
  engineName: "Stockfish 16",
};

function mount(props: Partial<TableProps> = {}) {
  const { container } = render(
    <MantineProvider>
      <BestMovesTable {...baseProps} {...props} />
    </MantineProvider>,
  );
  return container;
}

test("explains an invalid position", () => {
  const container = mount({ error: { kind: "invalidFen", fen: "bad" } as never });

  expect(text(container)).toContain("Invalid position");
});

test("says when the game is over", () => {
  const container = mount({ isGameOver: true });

  expect(text(container)).toContain("Game is over");
});

test("shows placeholders while the engine thinks", () => {
  const container = mount({ multiPv: 3 });

  expect(container.querySelectorAll(".mantine-Skeleton-root")).toHaveLength(3);
});

test("asks to start the engine when it is off", () => {
  const container = mount({ enabled: false });

  expect(text(container)).toContain("Board.Analysis.InactiveEngine");
});

test("reports that no analysis is available", () => {
  const container = mount({ engineVariations: [] });

  expect(text(container)).toContain("No analysis available");
});

test("renders nothing without a final position", () => {
  const container = mount({
    engineVariations: [{ sanMoves: ["e4"], score: { value: 20, type: "cp" } as never }],
    finalFen: null,
  });

  expect(container.querySelectorAll("tr")).toHaveLength(0);
});

test("renders one row per engine variation", () => {
  const container = mount({
    engineVariations: [
      { sanMoves: ["e4", "e5"], score: { value: 20, type: "cp" } as never },
      { sanMoves: ["d4"], score: { value: -35, type: "cp" } as never },
    ],
  });

  const visible = text(container);
  expect(visible).toContain("row:Stockfish 16:e4,e5:4:white");
  expect(visible).toContain("row:Stockfish 16:d4:4:white");
  expect(visible).toContain("threat:no");
});

test("swaps the position when the threat toggle is on", () => {
  const container = mount({
    engineVariations: [{ sanMoves: ["e4"], score: { value: 0, type: "cp" } as never }],
    effectiveThreat: true,
  });

  const visible = text(container);
  expect(visible).toContain("threat:yes");
  expect(visible).toContain(" b - - 0 1");
  expect(visible).not.toContain(" w - - 0 1");
});

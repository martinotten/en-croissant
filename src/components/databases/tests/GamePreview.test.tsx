import { MantineProvider } from "@mantine/core";
import { SWRConfig } from "swr";
import { beforeEach, describe, expect, it, vi } from "vitest";
import GamePreview from "../GamePreview";
import type { GameHeaders } from "@/domain/game/headers";
import type { TreeState } from "@/domain/tree/node";
import { act, render } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  parsePGN: vi.fn<() => Promise<TreeState>>(),
  boards: [] as { fen: string; orientation: string }[],
  notations: 0,
  controls: 0,
  openings: 0,
}));

vi.mock("@/utils/pgnImport", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/pgnImport")>()),
  parsePGN: mocks.parsePGN,
}));
vi.mock("@/chessground/Chessground", () => ({
  Chessground: (props: { fen: string; orientation: string }) => {
    mocks.boards.push(props);
    return <div data-testid="board" />;
  },
}));
vi.mock("../../common/GameNotation", () => ({
  default: () => {
    mocks.notations += 1;
    return <div data-testid="notation" />;
  },
}));
vi.mock("../../common/MoveControls", () => ({
  default: () => {
    mocks.controls += 1;
    return <div data-testid="controls" />;
  },
}));
vi.mock("../../common/OpeningName", () => ({
  default: () => {
    mocks.openings += 1;
    return <div data-testid="opening" />;
  },
}));

/** The mandatory PGN headers of a parsed game. */
function headers(overrides: Partial<GameHeaders> = {}): GameHeaders {
  return {
    id: 1,
    fen: "fen-a",
    event: "Test event",
    site: "?",
    white: "White",
    black: "Black",
    result: "*",
    ...overrides,
  };
}

function node(fen: string, children: TreeState["root"]["children"] = []) {
  return {
    fen,
    move: { from: 12, to: 28 },
    san: "e4",
    children,
    score: null,
    depth: null,
    halfMoves: 0,
    shapes: [],
    annotations: [],
    comment: "",
  };
}

/** A root with a two-ply main line and a side variation. */
function game(): TreeState {
  const leaf = node("fen-c");
  const main = node("fen-b", [leaf]);
  const root = node("fen-a", [main, node("fen-side")]);
  return {
    root,
    headers: headers(),
    position: [],
    dirty: false,
    report: { inProgress: false },
  };
}

function renderPreview(
  overrides: {
    pgn?: string;
    headers?: TreeState["headers"];
    hideControls?: boolean;
    showOpening?: boolean;
    startAtEnd?: boolean;
  } = {},
) {
  const props = {
    pgn: "1. e4 c5 2. Nf3 *",
    ...overrides,
  };
  const view = render(
    <MantineProvider>
      <SWRConfig value={{ provider: () => new Map() }}>
        <GamePreview {...props} />
      </SWRConfig>
    </MantineProvider>,
  );
  return view;
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  mocks.boards.length = 0;
  mocks.notations = 0;
  mocks.controls = 0;
  mocks.openings = 0;
  mocks.parsePGN.mockResolvedValue(game());
});

describe("GamePreview", () => {
  it("renders nothing until the pgn is parsed", () => {
    mocks.parsePGN.mockReturnValue(new Promise(() => {}));
    renderPreview();

    expect(document.body.querySelector('[data-testid="board"]')).toBeNull();
    expect(mocks.parsePGN).toHaveBeenCalledWith("1. e4 c5 2. Nf3 *", undefined);
  });

  it("parses the pgn together with the header fen", async () => {
    renderPreview({ headers: headers({ fen: "custom fen" }) });
    await act(async () => {});

    expect(mocks.parsePGN).toHaveBeenCalledWith("1. e4 c5 2. Nf3 *", "custom fen");
  });

  it("shows the board, the notation and the controls at the start of the game", async () => {
    renderPreview();
    await act(async () => {});

    expect(mocks.boards.at(-1)!.fen).toBe("fen-a");
    expect(document.body.querySelector('[data-testid="notation"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="controls"]')).not.toBeNull();
    expect(mocks.openings).toBe(0);
  });

  it("names the opening on request", async () => {
    renderPreview({ showOpening: true });
    await act(async () => {});

    expect(mocks.openings).toBe(1);
    expect(document.body.querySelector('[data-testid="opening"]')).not.toBeNull();
  });

  it("hides the notation and the controls", async () => {
    renderPreview({ hideControls: true });
    await act(async () => {});

    expect(document.body.querySelector('[data-testid="notation"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="controls"]')).toBeNull();
    // the board is still there
    expect(mocks.boards.at(-1)!.fen).toBe("fen-a");
  });

  it("starts at the end of the main line", async () => {
    renderPreview({ startAtEnd: true });
    await act(async () => {});

    // the side variation is not part of the main line
    expect(mocks.boards.at(-1)!.fen).toBe("fen-c");
  });

  it("orients the board from the parsed headers and falls back to white", async () => {
    mocks.parsePGN.mockResolvedValue({ ...game(), headers: headers({ orientation: "black" }) });
    renderPreview();
    await act(async () => {});
    expect(mocks.boards.at(-1)!.orientation).toBe("black");

    mocks.parsePGN.mockResolvedValue(game());
    renderPreview();
    await act(async () => {});
    expect(mocks.boards.at(-1)!.orientation).toBe("white");
  });

  it("steps through the game with the mouse wheel", async () => {
    renderPreview();
    await act(async () => {});

    const board = document.body.querySelector('[data-testid="board"]')!.parentElement!;
    const wheel = (deltaY: number) =>
      act(() => {
        board.dispatchEvent(new WheelEvent("wheel", { deltaY, bubbles: true, cancelable: true }));
      });

    wheel(120);
    await act(async () => {});
    expect(mocks.boards.at(-1)!.fen).toBe("fen-b");

    wheel(120);
    await act(async () => {});
    expect(mocks.boards.at(-1)!.fen).toBe("fen-c");

    // the last ply is not left
    wheel(120);
    await act(async () => {});
    expect(mocks.boards.at(-1)!.fen).toBe("fen-c");

    wheel(-120);
    await act(async () => {});
    expect(mocks.boards.at(-1)!.fen).toBe("fen-b");
  });

  it("keys the preview on the pgn so a new game remounts it", async () => {
    const { rerender } = renderPreview();
    await act(async () => {});
    expect(mocks.boards.at(-1)!.fen).toBe("fen-a");

    mocks.parsePGN.mockResolvedValue({
      ...game(),
      root: node("fen-other", [node("fen-x")]),
    });
    rerender(
      <MantineProvider>
        <SWRConfig value={{ provider: () => new Map() }}>
          <GamePreview pgn={"2. d4 *"} />
        </SWRConfig>
      </MantineProvider>,
    );
    await act(async () => {});

    expect(mocks.boards.at(-1)!.fen).toBe("fen-other");
  });
});

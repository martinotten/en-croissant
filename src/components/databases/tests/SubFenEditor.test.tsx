import { MantineProvider } from "@mantine/core";
import type { Piece } from "chessops";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { SubFenEditor } from "../SubFenEditor";
import { act, click, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  board: [] as {
    fen: string;
    events?: { select: (key: string) => void };
    setBoardFen: (fen: string) => void;
  }[],
  grid: [] as {
    fen: string;
    selectedPiece: Piece | null;
    onPut: (fen: string) => void;
    onSelectPiece: (piece: Piece | null) => void;
  }[],
}));

// chessground measures the board through the layout, which jsdom does not have;
// the editor is tested through the callbacks it hands down
vi.mock("@/chessground/Chessground", () => ({
  Chessground: (props: {
    fen: string;
    events?: { select: (key: string) => void };
    setBoardFen: (fen: string) => void;
  }) => {
    mocks.board.push(props);
    return <div data-testid="board" />;
  },
}));
vi.mock("../../boards/PiecesGrid", () => ({
  default: (props: {
    fen: string;
    selectedPiece: Piece | null;
    onPut: (fen: string) => void;
    onSelectPiece: (piece: Piece | null) => void;
  }) => {
    mocks.grid.push(props);
    return <div data-testid="pieces" />;
  },
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

const START = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR";
const EMPTY = "8/8/8/8/8/8/8/8";

function renderEditor(value: string, onChange = vi.fn<(fen: string) => void>()) {
  const view = render(
    <MantineProvider>
      <SubFenEditor value={value} onChange={onChange} />
    </MantineProvider>,
  );
  return { ...view, onChange, board: () => mocks.board.at(-1)!, grid: () => mocks.grid.at(-1)! };
}

function button(label: string) {
  const element = [...document.body.querySelectorAll("button")].find((candidate) =>
    (candidate.textContent ?? "").includes(label),
  );
  if (!element) throw new Error(`no button labelled ${label}`);
  return element;
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  mocks.board.length = 0;
  mocks.grid.length = 0;
});

describe("SubFenEditor", () => {
  it("feeds the board the position field of the value", () => {
    renderEditor(`${START} w - - 0 1`);

    expect(mocks.board[0].fen).toBe(`${START} w - - 0 1`);
    expect(mocks.grid[0].fen).toBe(`${START} w - - 0 1`);
  });

  it("defaults to the empty board when the value has no position", () => {
    renderEditor("");

    expect(mocks.board[0].fen).toBe(`${EMPTY} w - - 0 1`);
  });

  it("warns and edits from an empty board when the position does not parse", () => {
    renderEditor("not a fen");

    expect(text(document.body)).toContain("Invalid board pattern");
    expect(mocks.board[0].fen).toBe(`${EMPTY} w - - 0 1`);
  });

  it("drops the clock fields when the board changes", () => {
    const { onChange, board } = renderEditor(START);

    act(() => board().setBoardFen(`${EMPTY} w Kq - 40 17`));

    expect(onChange).toHaveBeenCalledWith(EMPTY);
  });

  it("resets to the starting position and to an empty board", () => {
    const { onChange } = renderEditor(START);

    click(button("Fen.Start"));
    expect(onChange).toHaveBeenCalledWith("rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR");

    click(button("Fen.Empty"));
    expect(onChange).toHaveBeenLastCalledWith(EMPTY);
  });

  it("places the selected piece on an empty square", () => {
    const { onChange, board, grid } = renderEditor(START);
    const knight: Piece = { role: "knight", color: "white" };

    act(() => grid().onSelectPiece(knight));
    expect(grid().selectedPiece).toEqual(knight);

    act(() => board().events!.select("e4"));

    const placed = onChange.mock.calls.at(-1)![0];
    expect(placed.split("/")[4]).toBe("4N3");
    // the selection is kept so several squares can be filled
    expect(grid().selectedPiece).toEqual(knight);
  });

  it("ignores a square click before a piece is selected", () => {
    const { onChange, board } = renderEditor(START);

    act(() => board().events!.select("e4"));

    expect(onChange).not.toHaveBeenCalled();
  });

  it("ignores a square that already holds a piece", () => {
    const { onChange, board, grid } = renderEditor(START);

    act(() => grid().onSelectPiece({ role: "queen", color: "white" }));
    act(() => board().events!.select("d1"));

    expect(onChange).not.toHaveBeenCalled();
  });

  it("ignores a square name the board does not know", () => {
    const { onChange, board, grid } = renderEditor(START);

    act(() => grid().onSelectPiece({ role: "rook", color: "black" }));
    act(() => board().events!.select("z9"));

    expect(onChange).not.toHaveBeenCalled();
  });

  it("clears the selection after putting a piece from the grid", () => {
    const { onChange, grid } = renderEditor(START);

    act(() => grid().onSelectPiece({ role: "bishop", color: "black" }));
    act(() => grid().onPut(`${EMPTY} w - - 0 1`));

    expect(onChange).toHaveBeenCalledWith(EMPTY);
    expect(grid().selectedPiece).toBeNull();
  });

  it("keeps the clock fields of an invalid value out of the board", () => {
    renderEditor("8/8/8/8/8/8/8/8 w - - 0 1");

    expect(mocks.board[0].fen).toBe("8/8/8/8/8/8/8/8 w - - 0 1");
    expect(text(document.body)).not.toContain("Invalid board pattern");
  });
});

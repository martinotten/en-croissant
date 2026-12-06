import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import GameCard from "../GameCard";
import type { NormalizedGame } from "@/application/databases/types";
import { act, click, flush, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  getDbInfo: vi.fn<() => Promise<unknown>>(),
  deleteDbGame: vi.fn<() => Promise<unknown>>(),
  ask: vi.fn<() => Promise<boolean>>(),
  createTab: vi.fn<() => Promise<string>>(),
  navigate: vi.fn<() => void>(),
  globalMutate: vi.fn<(predicate: unknown, value: unknown, options: unknown) => Promise<unknown>>(),
}));

vi.mock("@/bindings", () => ({
  commands: { getDbInfo: mocks.getDbInfo, deleteDbGame: mocks.deleteDbGame },
}));
vi.mock("@tanstack/react-router", () => ({ useNavigate: () => mocks.navigate }));
vi.mock("@tauri-apps/plugin-dialog", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/plugin-dialog")>()),
  ask: mocks.ask,
}));
vi.mock("@/utils/tabs", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/tabs")>()),
  createTab: mocks.createTab,
}));
vi.mock("swr", () => ({ useSWRConfig: () => ({ mutate: mocks.globalMutate }) }));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock("@tauri-apps/plugin-log", () => ({
  error: vi.fn<(message: string) => Promise<void>>(),
  warn: vi.fn<(message: string) => Promise<void>>(),
}));
vi.mock("../GamePreview", () => ({ default: () => <div data-testid="game-preview" /> }));
vi.mock("../../common/GameInfo", () => ({
  default: ({ headers }: { headers: NormalizedGame }) => (
    <div data-testid="game-info">{`${headers.white} - ${headers.black}`}</div>
  ),
}));

const game: NormalizedGame = {
  id: 7,
  fen: "start",
  event: "World Championship",
  site: "Reykjavik",
  white: "Alice",
  black: "Bob",
  result: "1-0",
  moves: "1. e4 *",
};

function renderCard(overrides: Partial<NormalizedGame> = {}) {
  const mutate = vi.fn<() => void>();
  const view = render(
    <MantineProvider>
      <GameCard game={{ ...game, ...overrides }} file="/db/master.duckdb" mutate={mutate} />
    </MantineProvider>,
  );
  return { ...view, mutate };
}

function trashIcon() {
  const icon = document.body.querySelector('[class*="mantine-ActionIcon"]');
  if (!icon) throw new Error("no delete icon");
  return icon as Element;
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  mocks.getDbInfo.mockResolvedValue({
    status: "ok",
    data: { title: "Master", filename: "master.duckdb" },
  });
  mocks.deleteDbGame.mockResolvedValue({ status: "ok", data: undefined });
  mocks.ask.mockResolvedValue(true);
  mocks.createTab.mockResolvedValue("tab");
  mocks.globalMutate.mockResolvedValue(undefined);
});

describe("GameCard", () => {
  it("shows the game headers and the preview of its moves", () => {
    renderCard();

    expect(document.body.querySelector('[data-testid="game-info"]')?.textContent).toBe(
      "Alice - Bob",
    );
    expect(document.body.querySelector('[data-testid="game-preview"]')).not.toBeNull();
    expect(text(document.body)).toContain("Board.Action.AnalyzeGame");
  });

  it("opens the game for analysis in a new tab", () => {
    const { mutate } = renderCard();

    click(
      [...document.body.querySelectorAll("button")].find((button) =>
        (button.textContent ?? "").includes("Board.Action.AnalyzeGame"),
      ) as Element,
    );

    expect(mocks.createTab).toHaveBeenCalledWith(
      expect.objectContaining({
        tab: { name: "Alice - Bob", type: "analysis" },
        pgn: "1. e4 *",
        headers: game,
        gameOrigin: { kind: "database", database: "/db/master.duckdb", gameId: 7 },
      }),
    );
    expect(mocks.navigate).toHaveBeenCalledWith({ to: "/" });
    expect(mutate).not.toHaveBeenCalled();
  });

  it("deletes the game after the confirmation and refreshes every cache", async () => {
    const { mutate } = renderCard();

    click(trashIcon());
    await act(async () => {});

    expect(mocks.getDbInfo).toHaveBeenCalledWith("/db/master.duckdb");
    expect(mocks.ask).toHaveBeenCalledWith(
      "Delete exactly 1 game from “Master”?\n/db/master.duckdb\nThis cannot be undone.",
      { title: "Delete game", kind: "warning" },
    );
    expect(mocks.deleteDbGame).toHaveBeenCalledWith("/db/master.duckdb", 7);
    expect(mutate).toHaveBeenCalled();

    const predicate = mocks.globalMutate.mock.calls[0][0] as (key: unknown) => boolean;
    expect(predicate("databases")).toBe(true);
    for (const key of [
      "games",
      "position-games",
      "tournament-games",
      "players",
      "tournaments",
      "player-game-info",
    ]) {
      expect(predicate([key, "file"])).toBe(true);
    }
    expect(predicate(["unknown", "file"])).toBe(false);
    expect(predicate(7)).toBe(false);
    expect(mocks.globalMutate).toHaveBeenCalledWith(expect.any(Function), undefined, {
      revalidate: true,
    });
  });

  it("falls back to the file name when the database has no title", async () => {
    mocks.getDbInfo.mockResolvedValue({
      status: "ok",
      data: { title: "", filename: "master.duckdb" },
    });
    renderCard();

    click(trashIcon());
    await act(async () => {});

    expect(mocks.ask).toHaveBeenCalledWith(
      expect.stringContaining("master.duckdb"),
      expect.anything(),
    );
  });

  it("keeps the game when the confirmation is declined", async () => {
    mocks.ask.mockResolvedValue(false);
    const { mutate } = renderCard();

    click(trashIcon());
    await act(async () => {});

    expect(mocks.deleteDbGame).not.toHaveBeenCalled();
    expect(mutate).not.toHaveBeenCalled();
    expect(mocks.globalMutate).not.toHaveBeenCalled();
  });

  it("swallows a command failure reported by unwrap", async () => {
    mocks.getDbInfo.mockResolvedValue({ status: "error", error: "locked" });
    const { mutate } = renderCard();

    click(trashIcon());
    await act(async () => {});

    expect(mocks.ask).not.toHaveBeenCalled();
    expect(mocks.deleteDbGame).not.toHaveBeenCalled();
    expect(mutate).not.toHaveBeenCalled();
  });

  it("keys the headers and the preview on the game id", async () => {
    const { rerender } = renderCard({ id: 1 });
    const first = document.body.querySelector('[data-testid="game-info"]');

    rerender(
      <MantineProvider>
        <GameCard
          game={{ ...game, id: 2, white: "Cara" }}
          file="/db/master.duckdb"
          mutate={vi.fn<() => void>()}
        />
      </MantineProvider>,
    );
    await flush();

    expect(document.body.querySelector('[data-testid="game-info"]')).not.toBe(first);
    expect(text(document.body)).toContain("Cara - Bob");
  });
});

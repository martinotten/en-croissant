import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import PlayerCard from "../PlayerCard";
import type { Player } from "@/application/databases/types";
import { act, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  getPlayersGameInfo: vi.fn<() => Promise<unknown>>(),
}));

vi.mock("@/bindings", () => ({
  commands: { getPlayersGameInfo: mocks.getPlayersGameInfo },
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock("@tauri-apps/plugin-log", () => ({
  error: vi.fn<(message: string) => Promise<void>>(),
  warn: vi.fn<(message: string) => Promise<void>>(),
}));
vi.mock("../../home/PersonalCard", () => ({
  default: ({
    name,
    info,
    isDatabase,
    openingSources,
  }: {
    name: string;
    info: unknown;
    isDatabase: boolean;
    openingSources: unknown[];
  }) => (
    <div
      data-testid="personal-card"
      data-name={name}
      data-database={String(isDatabase)}
      data-sources={JSON.stringify(openingSources)}
    >
      {JSON.stringify(info)}
    </div>
  ),
}));

const alice: Player = { name: "Alice", elo: 2100 };

function renderCard(player: Player | null, file: string) {
  return render(
    <MantineProvider>
      <PlayerCard player={player as Player} file={file} />
    </MantineProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  mocks.getPlayersGameInfo.mockResolvedValue({ status: "ok", data: { openings: [] } });
});

describe("PlayerCard", () => {
  it("processes the data while the game info loads", () => {
    mocks.getPlayersGameInfo.mockReturnValue(new Promise(() => {}));
    renderCard(alice, "/db/loading.duckdb");

    expect(text(document.body)).toContain("Databases.Player.ProcessingData");
    expect(document.body.querySelector('[class*="mantine-Loader"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="personal-card"]')).toBeNull();
  });

  it("hands the unwrapped info, the flag and the opening source to the personal card", async () => {
    renderCard(alice, "/db/master.duckdb");
    await act(async () => {});

    expect(mocks.getPlayersGameInfo).toHaveBeenCalledWith("/db/master.duckdb", "Alice");
    const card = document.body.querySelector('[data-testid="personal-card"]')!;
    expect(card.getAttribute("data-name")).toBe("Alice");
    expect(card.getAttribute("data-database")).toBe("true");
    expect(card.getAttribute("data-sources")).toBe(
      JSON.stringify([{ file: "/db/master.duckdb", player: "Alice" }]),
    );
    expect(text(document.body)).toContain("openings");
  });

  it("reports a failed game-info query", async () => {
    mocks.getPlayersGameInfo.mockResolvedValue({ status: "error", error: "locked" });
    renderCard(alice, "/db/broken.duckdb");
    await act(async () => {});

    expect(text(document.body)).toContain("Common.Error: locked");
    expect(document.body.querySelector('[data-testid="personal-card"]')).toBeNull();
  });

  it("reports a thrown game-info query", async () => {
    mocks.getPlayersGameInfo.mockRejectedValue("not an error object");
    renderCard(alice, "/db/thrown.duckdb");
    await act(async () => {});

    expect(text(document.body)).toContain("Common.Error: not an error object");
  });

  it("never queries a player without a name", async () => {
    renderCard({ name: null, elo: null }, "/db/anonymous.duckdb");
    await act(async () => {});

    expect(mocks.getPlayersGameInfo).not.toHaveBeenCalled();
    expect(document.body.querySelector('[data-testid="personal-card"]')).toBeNull();
    expect(text(document.body)).not.toContain("Databases.Player.ProcessingData");
  });
});

import { expect, it, vi } from "vitest";
import { gameImports } from "@/presentation/gameImports";
import { getGameFromUrl } from "@/utils/import";

vi.mock("@/presentation/gameImports", () => ({
    gameImports: { getGameFromUrl: vi.fn<(url: string) => Promise<string>>(async () => "pgn") },
}));

it("forwards the url to the game imports", async () => {
    await expect(getGameFromUrl("https://lichess.org/abc")).resolves.toBe("pgn");
    expect(gameImports.getGameFromUrl).toHaveBeenCalledWith("https://lichess.org/abc");
});

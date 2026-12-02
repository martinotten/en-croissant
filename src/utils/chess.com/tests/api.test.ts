import { describe, expect, it, vi } from "vitest";
import type { ChessComStats } from "@/application/accounts/ports";

const mocks = vi.hoisted(() => {
    const lookupChessComAccount = vi.fn<(player: string) => Promise<unknown>>();
    const downloadChessComGames = vi.fn<(player: string, ts: number | null) => Promise<unknown>>();
    const getChessComGameFromUrl = vi.fn<(url: string) => Promise<unknown>>();
    return { lookupChessComAccount, downloadChessComGames, getChessComGameFromUrl };
});

vi.mock("@/presentation/gameImports", () => ({ gameImports: mocks }));

import { downloadChessCom, getChessComAccount, getChesscomGame, getStats } from "../api";

describe("chess.com api", () => {
    it("delegates account lookups", async () => {
        mocks.lookupChessComAccount.mockResolvedValue({ username: "magnus" });

        await expect(getChessComAccount("magnus")).resolves.toEqual({ username: "magnus" });
        expect(mocks.lookupChessComAccount).toHaveBeenCalledWith("magnus");
    });

    it("delegates downloads and game lookups", async () => {
        mocks.downloadChessComGames.mockResolvedValue(["report"]);
        mocks.getChessComGameFromUrl.mockResolvedValue({ id: 1 });

        await expect(downloadChessCom("magnus", 1700000000000)).resolves.toEqual(["report"]);
        await expect(getChesscomGame("https://chess.com/game/1")).resolves.toEqual({ id: 1 });

        expect(mocks.downloadChessComGames).toHaveBeenCalledWith("magnus", 1700000000000);
        expect(mocks.getChessComGameFromUrl).toHaveBeenCalledWith("https://chess.com/game/1");
    });
});

describe("getStats", () => {
    it("returns an empty list without any ratings", () => {
        expect(getStats({} as ChessComStats)).toEqual([]);
    });

    it("maps every present rating to a chart entry", () => {
        const stats = {
            chess_bullet: { last: { rating: 3100 } },
            chess_blitz: { last: { rating: 3000 } },
            chess_rapid: { last: { rating: 2900 } },
            chess_daily: { last: { rating: 2500 } },
        } as unknown as ChessComStats;

        expect(getStats(stats)).toEqual([
            { value: 3100, label: "Bullet" },
            { value: 3000, label: "Blitz" },
            { value: 2900, label: "Rapid" },
            { value: 2500, label: "Daily" },
        ]);
    });

    it("skips the ratings that are missing", () => {
        const stats = {
            chess_blitz: { last: { rating: 3000 } },
            chess_daily: { last: { rating: 2500 } },
        } as unknown as ChessComStats;

        expect(getStats(stats)).toEqual([
            { value: 3000, label: "Blitz" },
            { value: 2500, label: "Daily" },
        ]);
    });
});

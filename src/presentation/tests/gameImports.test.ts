import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/application/network-imports/getGameFromUrl", () => ({
    getGameFromUrl: vi.fn(async () => "game"),
    getChessComGameFromUrl: vi.fn(async () => null),
}));
vi.mock("@/application/accounts/lookupAccount", () => ({
    lookupChessComAccount: vi.fn(async () => ({ username: "a" })),
    lookupLichessAccount: vi.fn(async () => ({ username: "b" })),
}));
vi.mock("@/application/accounts/downloadGames", () => ({
    downloadChessComGames: vi.fn(async () => undefined),
    downloadLichessGames: vi.fn(async () => undefined),
}));
vi.mock("@/adapters/network-imports/chessComGame", () => ({
    createChessComGameAdapter: vi.fn(() => ({ kind: "chessCom" })),
}));
vi.mock("@/adapters/network-imports/lichessGame", () => ({
    createLichessGameAdapter: vi.fn(() => ({ kind: "lichess", getGame: vi.fn(async () => "pgn") })),
}));
vi.mock("@/adapters/network-accounts/chessComAccount", () => ({
    createChessComAccountAdapter: vi.fn(() => ({ kind: "chessComAccount" })),
}));
vi.mock("@/adapters/network-accounts/lichessAccount", () => ({
    createLichessAccountAdapter: vi.fn(() => ({ kind: "lichessAccount" })),
}));
vi.mock("@/adapters/network-accounts/chessComDownload", () => ({
    createChessComDownloadAdapter: vi.fn(() => ({ kind: "chessComDownload" })),
}));
vi.mock("@/adapters/tauri/accountDownloads", () => ({
    tauriAccountFiles: { kind: "files" },
    tauriAccountLog: { kind: "accountLog" },
    tauriAccountProgress: { kind: "progress" },
    tauriLichessDownload: { kind: "lichessDownload" },
}));
vi.mock("@/adapters/tauri/networkHttp", () => ({
    tauriNetworkHttp: { kind: "http" },
    tauriNetworkLog: { kind: "networkLog" },
}));
vi.mock("@/utils/http", () => ({ apiHeaders: { kind: "headers" } }));
vi.mock("@/adapters/feedback/mantineFeedback", () => ({
    mantineFeedback: { kind: "feedback" },
}));

import { downloadChessComGames, downloadLichessGames } from "@/application/accounts/downloadGames";
import { lookupChessComAccount, lookupLichessAccount } from "@/application/accounts/lookupAccount";
import {
    getChessComGameFromUrl,
    getGameFromUrl,
} from "@/application/network-imports/getGameFromUrl";
import { gameImports } from "@/presentation/gameImports";

const feedback = { kind: "feedback" };
const networkLog = { kind: "networkLog" };

afterEach(() => {
    vi.clearAllMocks();
});

describe("gameImports wiring", () => {
    it("imports a game from an url", async () => {
        await expect(gameImports.getGameFromUrl("https://lichess.org/abc")).resolves.toBe("game");

        expect(getGameFromUrl).toHaveBeenCalledWith("https://lichess.org/abc", {
            chessCom: { kind: "chessCom" },
            lichess: { kind: "lichess", getGame: expect.any(Function) },
            feedback,
            log: networkLog,
        });
    });

    it("imports a chess.com game from an url", async () => {
        await expect(gameImports.getChessComGameFromUrl("https://chess.com/abc")).resolves.toBeNull();

        expect(getChessComGameFromUrl).toHaveBeenCalledWith("https://chess.com/abc", {
            chessCom: { kind: "chessCom" },
            lichess: { kind: "lichess", getGame: expect.any(Function) },
            feedback,
            log: networkLog,
        });
    });

    it("fetches a lichess game by id", async () => {
        await expect(gameImports.getLichessGame("abcd1234")).resolves.toBe("pgn");
    });

    it("looks up chess.com accounts", async () => {
        await expect(gameImports.lookupChessComAccount("alice")).resolves.toEqual({ username: "a" });

        expect(lookupChessComAccount).toHaveBeenCalledWith("alice", {
            account: { kind: "chessComAccount" },
            feedback,
            log: networkLog,
        });
    });

    it("looks up lichess accounts", async () => {
        await gameImports.lookupLichessAccount({ username: "bob", token: "tok" });

        expect(lookupLichessAccount).toHaveBeenCalledWith(
            { username: "bob", token: "tok" },
            {
                account: { kind: "lichessAccount" },
                feedback,
                log: networkLog,
            },
        );
    });

    it("downloads chess.com games", async () => {
        await gameImports.downloadChessComGames("alice", 1_700_000_000);

        expect(downloadChessComGames).toHaveBeenCalledWith("alice", 1_700_000_000, {
            provider: { kind: "chessComDownload" },
            files: { kind: "files" },
            progress: { kind: "progress" },
            feedback,
            log: { kind: "accountLog" },
        });
    });

    it("downloads lichess games", async () => {
        await gameImports.downloadLichessGames("bob", null, 100, "tok");

        expect(downloadLichessGames).toHaveBeenCalledWith("bob", null, 100, "tok", {
            kind: "lichessDownload",
        });
    });
});

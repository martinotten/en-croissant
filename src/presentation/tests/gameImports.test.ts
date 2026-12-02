import { afterEach, describe, expect, it, vi } from "vitest";

const { getGame } = vi.hoisted(() => ({
    getGame: vi.fn<(gameId: string) => Promise<string>>().mockResolvedValue("pgn"),
}));

vi.mock("@/application/network-imports/getGameFromUrl", () => ({
    getGameFromUrl: vi
        .fn<(url: string, ports: unknown) => Promise<string>>()
        .mockResolvedValue("game"),
    getChessComGameFromUrl: vi
        .fn<(url: string, ports: unknown) => Promise<string | null>>()
        .mockResolvedValue(null),
}));
vi.mock("@/application/accounts/lookupAccount", () => ({
    lookupChessComAccount: vi
        .fn<(username: string, ports: unknown) => Promise<unknown>>()
        .mockResolvedValue({ username: "a" }),
    lookupLichessAccount: vi
        .fn<(input: unknown, ports: unknown) => Promise<unknown>>()
        .mockResolvedValue({ username: "b" }),
}));
vi.mock("@/application/accounts/downloadGames", () => ({
    downloadChessComGames: vi
        .fn<(...args: unknown[]) => Promise<void>>()
        .mockResolvedValue(undefined),
    downloadLichessGames: vi
        .fn<(...args: unknown[]) => Promise<void>>()
        .mockResolvedValue(undefined),
}));
vi.mock("@/adapters/network-imports/chessComGame", () => ({
    createChessComGameAdapter: vi.fn<(ports: unknown) => unknown>(() => ({ kind: "chessCom" })),
}));
vi.mock("@/adapters/network-imports/lichessGame", () => ({
    createLichessGameAdapter: vi.fn<(http: unknown) => unknown>(() => ({
        kind: "lichess",
        getGame,
    })),
}));
vi.mock("@/adapters/network-accounts/chessComAccount", () => ({
    createChessComAccountAdapter: vi.fn<(ports: unknown) => unknown>(() => ({
        kind: "chessComAccount",
    })),
}));
vi.mock("@/adapters/network-accounts/lichessAccount", () => ({
    createLichessAccountAdapter: vi.fn<(ports: unknown) => unknown>(() => ({
        kind: "lichessAccount",
    })),
}));
vi.mock("@/adapters/network-accounts/chessComDownload", () => ({
    createChessComDownloadAdapter: vi.fn<(ports: unknown) => unknown>(() => ({
        kind: "chessComDownload",
    })),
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
import { createChessComAccountAdapter } from "@/adapters/network-accounts/chessComAccount";
import { createLichessAccountAdapter } from "@/adapters/network-accounts/lichessAccount";
import { createChessComDownloadAdapter } from "@/adapters/network-accounts/chessComDownload";
import { createChessComGameAdapter } from "@/adapters/network-imports/chessComGame";
import { createLichessGameAdapter } from "@/adapters/network-imports/lichessGame";
import { gameImports } from "@/presentation/gameImports";

const feedback = { kind: "feedback" };
const networkLog = { kind: "networkLog" };
const http = { kind: "http" };
const headers = { kind: "headers" };

// The adapters are built once while the module is evaluated, before any test runs,
// so the construction arguments have to be captured here — `clearAllMocks` in
// `afterEach` would erase them after the first test.
const construction = {
    chessComGame: vi.mocked(createChessComGameAdapter).mock.calls,
    lichessGame: vi.mocked(createLichessGameAdapter).mock.calls,
    chessComAccount: vi.mocked(createChessComAccountAdapter).mock.calls,
    lichessAccount: vi.mocked(createLichessAccountAdapter).mock.calls,
    chessComDownload: vi.mocked(createChessComDownloadAdapter).mock.calls,
};

afterEach(() => {
    vi.clearAllMocks();
});

describe("gameImports wiring", () => {
    it("builds the adapters from the tauri ports", () => {
        expect(construction.chessComGame).toEqual([[{ http, headers }]]);
        expect(construction.lichessGame).toEqual([[http]]);
        expect(construction.chessComAccount).toEqual([[{ http, headers }]]);
        expect(construction.lichessAccount).toEqual([[{ http, headers }]]);
        expect(construction.chessComDownload).toEqual([[{ http, headers }]]);
    });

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
        await expect(
            gameImports.getChessComGameFromUrl("https://chess.com/abc"),
        ).resolves.toBeNull();

        expect(getChessComGameFromUrl).toHaveBeenCalledWith("https://chess.com/abc", {
            chessCom: { kind: "chessCom" },
            lichess: { kind: "lichess", getGame: expect.any(Function) },
            feedback,
            log: networkLog,
        });
    });

    it("passes the game id to the lichess adapter", async () => {
        await expect(gameImports.getLichessGame("abcd1234")).resolves.toBe("pgn");

        expect(getGame).toHaveBeenCalledExactlyOnceWith("abcd1234");
    });

    it("looks up chess.com accounts", async () => {
        await expect(gameImports.lookupChessComAccount("alice")).resolves.toEqual({
            username: "a",
        });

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

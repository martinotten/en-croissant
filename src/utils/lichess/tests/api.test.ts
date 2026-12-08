import { beforeEach, describe, expect, it, vi } from "vitest";
import type { EngineOptions, GoMode } from "@/bindings";
import { INITIAL_FEN } from "chessops/fen";

const DEPTH: GoMode = { t: "Depth", c: 20 };

const mocks = vi.hoisted(() => ({
    fetch: vi.fn<(url: string, init?: unknown) => Promise<unknown>>(),
    lookupLichessAccount: vi.fn<(input: unknown) => Promise<unknown>>(),
    downloadLichessGames: vi.fn<(...args: unknown[]) => Promise<void>>(),
    getLichessGame: vi.fn<(id: string) => Promise<string>>(),
    parsePGN: vi.fn<(pgn: string) => Promise<unknown>>(),
}));

vi.mock("@tauri-apps/plugin-http", () => ({ fetch: mocks.fetch }));
vi.mock("@/presentation/gameImports", () => ({
    gameImports: {
        lookupLichessAccount: mocks.lookupLichessAccount,
        downloadLichessGames: mocks.downloadLichessGames,
        getLichessGame: mocks.getLichessGame,
    },
}));
vi.mock("@/utils/pgnImport", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@/utils/pgnImport")>();
    return { ...actual, parsePGN: mocks.parsePGN };
});

import {
    convertToNormalized,
    downloadLichess,
    getFidePlayer,
    getLichessAccount,
    getLichessGame,
    getLichessGames,
    getMasterGames,
    getTablebaseInfo,
} from "../api";

function jsonResponse(body: unknown, ok = true, status = 200, statusText = "OK") {
    return { ok, status, statusText, json: async () => body };
}

function engineOptions(overrides: Partial<EngineOptions> = {}): EngineOptions {
    return {
        fen: INITIAL_FEN,
        moves: [],
        extraOptions: [],
        ...overrides,
    } as EngineOptions;
}

beforeEach(() => {
    vi.clearAllMocks();
});

describe("convertToNormalized", () => {
    it("normalizes the games it could load and skips the ones that failed", async () => {
        mocks.getLichessGame.mockImplementation(async (id) => {
            if (id === "bad") throw new Error("offline");
            return "1. e4 e5 *";
        });
        mocks.parsePGN.mockResolvedValue({
            headers: { white: "Alice", black: "Bob" },
            root: { children: [{ children: [] }] },
        });

        const games = [{ id: "good" }, { id: "bad" }] as unknown as Parameters<
            typeof convertToNormalized
        >[0];

        const result = await convertToNormalized(games);

        expect(result).toHaveLength(1);
        expect(result[0]).toMatchObject({
            id: 0,
            white: "Alice",
            black: "Bob",
            moves: "1. e4 e5 *",
            ply_count: 1,
        });
    });
});

describe("account and download delegates", () => {
    it("asks the game import port for the account", async () => {
        mocks.lookupLichessAccount.mockResolvedValue({ username: "alice" });

        await expect(getLichessAccount({ username: "alice" })).resolves.toEqual({
            username: "alice",
        });
    });

    it("delegates downloads and single games", async () => {
        mocks.getLichessGame.mockResolvedValue("pgn");

        await downloadLichess("alice", 10, 5, () => {}, "token");
        await expect(getLichessGame("abcd")).resolves.toBe("pgn");

        expect(mocks.downloadLichessGames).toHaveBeenCalledWith("alice", 10, 5, "token");
        expect(mocks.getLichessGame).toHaveBeenCalledWith("abcd");
    });
});

describe("getBestMoves", () => {
    // The module keeps a per-FEN cloud-eval cache, so every case needs a fresh
    // module instance instead of relying on test order.
    async function coldGetBestMoves() {
        vi.resetModules();
        return (await import("../api")).getBestMoves;
    }
    it("returns null for an illegal position", async () => {
        const getBestMoves = await coldGetBestMoves();

        await expect(
            getBestMoves("tab", DEPTH, engineOptions({ fen: "not a fen" })),
        ).resolves.toBeNull();
    });

    it("returns null for an illegal move", async () => {
        const getBestMoves = await coldGetBestMoves();

        await expect(
            getBestMoves("tab", DEPTH, engineOptions({ moves: ["zzzz"] })),
        ).resolves.toBeNull();
    });

    it("maps cloud evaluation lines to best moves", async () => {
        const getBestMoves = await coldGetBestMoves();
        mocks.fetch.mockResolvedValue(
            jsonResponse({
                fen: INITIAL_FEN,
                knodes: 42,
                depth: 30,
                pvs: [
                    { cp: 35, moves: "e2e4 e7e5" },
                    { mate: 3, moves: "e2e4" },
                ],
            }),
        );

        const result = await getBestMoves("tab", DEPTH, engineOptions());

        expect(result).not.toBeNull();
        const [depth, moves] = result!;
        expect(depth).toBe(100);
        expect(moves).toHaveLength(2);
        expect(moves[0]).toMatchObject({
            score: { value: { type: "cp", value: 35 } },
            nodes: 42000,
            depth: 30,
            multipv: 1,
            sanMoves: ["e4", "e5"],
        });
        expect(moves[1].score.value).toEqual({ type: "mate", value: 3 });
        expect(moves[0].uciMoves).toEqual(["e2e4", "e7e5"]);
        expect(moves[1].uciMoves).toEqual(["e2e4"]);
        expect(mocks.fetch).toHaveBeenCalledWith(
            expect.stringContaining("multiPv=1"),
            expect.objectContaining({ headers: expect.any(Object) }),
        );
    });

    it("normalizes castling moves in cloud-eval lines", async () => {
        const getBestMoves = await coldGetBestMoves();
        const castlingFen = "r3k2r/8/8/8/8/8/8/R3K2R w KQkq - 0 1";
        mocks.fetch.mockResolvedValue(
            jsonResponse({
                fen: castlingFen,
                knodes: 42,
                depth: 30,
                pvs: [{ cp: 10, moves: "e1g1" }],
            }),
        );

        const result = await getBestMoves("tab", DEPTH, engineOptions({ fen: castlingFen }));

        expect(result).not.toBeNull();
        // the real uciNormalize maps the king's destination (g1) onto the rook's (h1)
        expect(result![1][0].uciMoves).toEqual(["e1h1"]);
    });

    it("honours the MultiPV option and caches the response", async () => {
        const getBestMoves = await coldGetBestMoves();
        mocks.fetch.mockClear();
        mocks.fetch.mockResolvedValue(
            jsonResponse({
                fen: INITIAL_FEN,
                knodes: 1,
                depth: 10,
                pvs: [{ cp: 0, moves: "e2e4" }],
            }),
        );
        const options = engineOptions({
            extraOptions: [{ name: "MultiPV", value: "3" }],
        } as Partial<EngineOptions>);

        await getBestMoves("tab", DEPTH, options);
        await getBestMoves("tab", DEPTH, options);

        expect(mocks.fetch).toHaveBeenCalledTimes(1);
        expect(mocks.fetch).toHaveBeenCalledWith(
            expect.stringContaining("multiPv=3"),
            expect.anything(),
        );
    });

    it("returns an empty list when the cloud has no evaluation", async () => {
        const getBestMoves = await coldGetBestMoves();
        mocks.fetch.mockResolvedValue(jsonResponse({ fen: "other-fen", knodes: 0, depth: 0 }));

        const result = await getBestMoves(
            "tab",
            DEPTH,
            engineOptions({ fen: "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1" }),
        );

        expect(result).toEqual([100, []]);
    });
});

describe("explorer endpoints", () => {
    it("queries the lichess explorer without a player", async () => {
        mocks.fetch.mockResolvedValue(jsonResponse({ white: 1, black: 2, draws: 3, moves: [] }));

        await getLichessGames("fen", { color: "white" });

        expect(mocks.fetch).toHaveBeenCalledWith(
            expect.stringMatching(/^https:\/\/explorer\.lichess\.org\/lichess\?fen=fen/),
            { headers: expect.any(Object) },
        );
    });

    it("queries the player explorer and sends the token", async () => {
        mocks.fetch.mockResolvedValue(jsonResponse({ white: 0, black: 0, draws: 0, moves: [] }));

        await getLichessGames("fen", { player: "alice", color: "black" }, "secret");

        const [url, init] = mocks.fetch.mock.calls[0];
        expect(url).toMatch(/^https:\/\/explorer\.lichess\.org\/player\?fen=fen/);
        expect((init as { headers: Record<string, string> }).headers.Authorization).toBe(
            "Bearer secret",
        );
    });

    it("throws when the lichess explorer fails", async () => {
        mocks.fetch.mockResolvedValue(jsonResponse({}, false, 429, "Too Many Requests"));

        await expect(getLichessGames("fen", { color: "white" })).rejects.toThrow(
            "Failed to fetch Lichess games: 429 Too Many Requests",
        );
    });

    it("queries the masters explorer", async () => {
        mocks.fetch.mockResolvedValue(jsonResponse({ white: 0, black: 0, draws: 0, moves: [] }));

        await getMasterGames("fen", {}, "secret");

        const [url, init] = mocks.fetch.mock.calls[0];
        expect(url).toMatch(/^https:\/\/explorer\.lichess\.org\/masters\?fen=fen/);
        expect((init as { headers: Record<string, string> }).headers.Authorization).toBe(
            "Bearer secret",
        );
    });

    it("throws when the masters explorer fails", async () => {
        mocks.fetch.mockResolvedValue(jsonResponse({}, false, 500, "Internal Server Error"));

        await expect(getMasterGames("fen", {})).rejects.toThrow(
            "Failed to fetch master games: 500 Internal Server Error",
        );
    });
});

describe("getTablebaseInfo", () => {
    it("loads the tablebase entry for the position", async () => {
        mocks.fetch.mockResolvedValue(jsonResponse({ category: "win", moves: [] }));

        await expect(getTablebaseInfo("fen")).resolves.toEqual({ category: "win", moves: [] });
        expect(mocks.fetch).toHaveBeenCalledWith("https://tablebase.lichess.org/standard?fen=fen", {
            headers: expect.any(Object),
        });
    });

    it("throws when the tablebase has no entry", async () => {
        mocks.fetch.mockResolvedValue(jsonResponse({}, false, 404, "Not Found"));

        await expect(getTablebaseInfo("fen")).rejects.toThrow(
            "Failed to load tablebase info for fen.",
        );
    });
});

describe("getFidePlayer", () => {
    it("looks a player up by id", async () => {
        mocks.fetch.mockResolvedValue(jsonResponse({ name: "Carlsen, Magnus" }));

        await expect(getFidePlayer("1503014")).resolves.toEqual({ name: "Carlsen, Magnus" });
        expect(mocks.fetch).toHaveBeenCalledWith("https://lichess.org/api/fide/player/1503014", {
            headers: expect.objectContaining({ Accept: "application/json" }),
        });
    });

    it("searches by name and returns the first hit", async () => {
        mocks.fetch.mockResolvedValue(jsonResponse([{ name: "Carlsen, Magnus" }]));

        await expect(getFidePlayer("Carlsen")).resolves.toEqual({ name: "Carlsen, Magnus" });
        expect(mocks.fetch).toHaveBeenCalledWith("https://lichess.org/api/fide/player?q=Carlsen", {
            headers: expect.objectContaining({ Accept: "application/json" }),
        });
    });

    it("throws when neither lookup succeeded", async () => {
        mocks.fetch.mockResolvedValue(jsonResponse({}, false, 404, "Not Found"));

        await expect(getFidePlayer("1503014")).rejects.toThrow("Player not found");
        await expect(getFidePlayer("Carlsen")).rejects.toThrow("Player not found");
    });
});

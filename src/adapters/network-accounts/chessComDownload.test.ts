import { expect, it, vi } from "vitest";
import type { NetworkHttpPort, NetworkResponse } from "@/application/network-imports/ports";
import { createChessComDownloadAdapter } from "./chessComDownload";

const headers = { "User-Agent": "en-croissant-test" };

function response(payload: unknown, status = 200): NetworkResponse {
    return {
        ok: status < 400,
        status,
        statusText: status < 400 ? "OK" : "Error",
        url: "https://api.chess.com/pub/player/test/games/archives",
        json: async () => payload,
        text: async () => JSON.stringify(payload),
    };
}

function adapterFor(...responses: NetworkResponse[]) {
    const get = vi.fn<NetworkHttpPort["get"]>();
    for (const r of responses) {
        get.mockResolvedValueOnce(r);
    }
    const adapter = createChessComDownloadAdapter({ http: { get }, headers: () => headers });
    return { adapter, get };
}

const game = {
    url: "https://www.chess.com/game/live/1",
    pgn: "[Event \"Live\"]\n1. e4 e5",
    time_control: "600",
    end_time: 1700000000,
    rated: true,
    initial_setup: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1",
    fen: "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1",
    rules: "chess",
    white: { rating: 1500, result: "win", username: "white" },
    black: { rating: 1600, result: "resigned", username: "black" },
};

it("loads the archive list of a player", async () => {
    const { adapter, get } = adapterFor(response({ archives: ["a", "b"] }));

    await expect(adapter.getArchives("test")).resolves.toEqual(["a", "b"]);
    expect(get).toHaveBeenCalledExactlyOnceWith(
        "https://api.chess.com/pub/player/test/games/archives",
        headers,
    );
});

it("returns the games of an archive", async () => {
    const { adapter, get } = adapterFor(response({ games: [game] }));

    await expect(adapter.getGames("https://archive")).resolves.toEqual({
        kind: "ok",
        status: 200,
        url: "https://api.chess.com/pub/player/test/games/archives",
        games: [{ pgn: game.pgn }],
    });
    expect(get).toHaveBeenCalledWith("https://archive", headers);
});

it("keeps a missing pgn as null", async () => {
    const { adapter } = adapterFor(response({ games: [{ ...game, pgn: null }] }));

    await expect(adapter.getGames("https://archive")).resolves.toMatchObject({
        kind: "ok",
        games: [{ pgn: null }],
    });
});

it("reports a malformed payload", async () => {
    const { adapter } = adapterFor(response({ games: [{ url: "x" }] }, 500));

    await expect(adapter.getGames("https://archive")).resolves.toEqual({
        kind: "invalid_response",
        status: 500,
        url: "https://api.chess.com/pub/player/test/games/archives",
    });
});

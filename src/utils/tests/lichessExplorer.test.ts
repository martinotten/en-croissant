import { expect, test } from "vitest";
import { getLichessGamesQueryParams, getMasterGamesQueryParams } from "../lichess/explorer";

test("builds Lichess games query params", () => {
    const params = getLichessGamesQueryParams("startpos", {
        color: "white",
        player: "alice",
        variant: "standard",
        speeds: ["blitz"],
        ratings: [1600],
        since: new Date(2020, 0),
        until: new Date(2021, 1),
        moves: 12,
        topGames: 3,
        recentGames: 2,
    });

    expect(params).toBe(
        "fen=startpos&player=alice&color=white&variant=standard&speeds=blitz&ratings=1600&since=2020-01&until=2021-02&moves=12&topGames=3&recentGames=2",
    );
});

test("includes fen when Lichess options are undefined", () => {
    expect(getLichessGamesQueryParams("startpos", undefined)).toBe("fen=startpos");
});

test("omits empty speed and rating filters and out-of-range game counts", () => {
    const params = getLichessGamesQueryParams("startpos", {
        color: "white",
        speeds: [],
        ratings: [],
        moves: 0,
        topGames: 5,
        recentGames: 5,
    });

    expect(params).toBe("fen=startpos&moves=0");
});

test("omits negative moves from Lichess params", () => {
    expect(getLichessGamesQueryParams("startpos", { color: "white", moves: -1 })).toBe(
        "fen=startpos",
    );
});

test("encodes the FEN in master query params", () => {
    expect(getMasterGamesQueryParams("a+b#c", undefined)).toBe("fen=a%2Bb%23c");
});

test("includes fen when master options are undefined", () => {
    expect(getMasterGamesQueryParams("startpos", undefined)).toBe("fen=startpos");
});

test("builds master games query params", () => {
    const params = getMasterGamesQueryParams("startpos", {
        since: new Date(2020, 5),
        until: new Date(2021, 7),
        moves: 10,
        topGames: 4,
    });

    expect(params).toBe("fen=startpos&since=2020&until=2021&moves=10&topGames=4");
});

test("includes only fen when master options are undefined", () => {
    expect(getMasterGamesQueryParams("startpos", undefined)).toBe("fen=startpos");
});

test("omits out-of-range master game counts", () => {
    expect(getMasterGamesQueryParams("startpos", { moves: -1, topGames: 16 })).toBe("fen=startpos");
});

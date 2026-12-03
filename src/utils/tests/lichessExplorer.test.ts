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

test("keeps topGames and recentGames at their upper bounds", () => {
    const params = getLichessGamesQueryParams("startpos", {
        color: "black",
        topGames: 4,
        recentGames: 4,
    });

    expect(params).toBe("fen=startpos&topGames=4&recentGames=4");
});

test("pads single-digit months in lichess date params", () => {
    const params = getLichessGamesQueryParams("startpos", {
        color: "white",
        since: new Date(2023, 8, 15),
        until: new Date(2023, 11, 15),
    });

    expect(params).toContain("since=2023-09");
    expect(params).toContain("until=2023-12");
});

test("keeps master topGames at its upper bound and omits it beyond", () => {
    expect(getMasterGamesQueryParams("startpos", { topGames: 15 })).toBe(
        "fen=startpos&topGames=15",
    );
    expect(getMasterGamesQueryParams("startpos", { topGames: 16 })).toBe("fen=startpos");
});

test("appends player only alongside color", () => {
    const params = getLichessGamesQueryParams("startpos", { color: "white", player: "alice" });

    expect(params).toContain("player=alice");
    expect(params).toContain("color=white");
});

test("omits player when color is missing", () => {
    // color is required by the schema, so build the object via a cast to exercise the guard
    const options = { player: "alice" } as Parameters<typeof getLichessGamesQueryParams>[1];

    expect(getLichessGamesQueryParams("startpos", options)).toBe("fen=startpos");
});

test("joins multiple speeds and ratings", () => {
    const params = getLichessGamesQueryParams("startpos", {
        color: "white",
        speeds: ["blitz", "rapid"],
        ratings: [1000, 2500],
    });

    expect(params).toContain("speeds=blitz%2Crapid");
    expect(params).toContain("ratings=1000%2C2500");
});

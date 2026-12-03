import { describe, expect, it } from "vitest";
import dayjs from "dayjs";
import type { PlayerGameInfo, StatsData } from "@/bindings";
import {
    buildRatingSeries,
    chartDataWithGaps,
    collectRatingDates,
    filterGamesInRange,
    playerEloDomain,
    summarizeRatings,
} from "../ratingData";

const date = (iso: string) => dayjs(iso, "YYYY-MM-DD", true).valueOf();

function game(isoDate: string, playerElo: number, timeControl = "100+10"): StatsData {
    return {
        date: isoDate,
        is_player_white: true,
        player_elo: playerElo,
        result: "Won",
        time_control: timeControl,
    };
}

function info(siteStats: { site: string; player: string; data: StatsData[] }[]): PlayerGameInfo {
    return { site_stats_data: siteStats };
}

// 100+10: lichess total 100 + 10*40 = 500 -> rapid (<1500, >=480).
// 10+10: total 410 -> blitz (<480).
const BLITZ = "10+10";

describe("collectRatingDates", () => {
    it("filters by website, account and time control, excludes elo <= 0, and sorts dates", () => {
        const fixture = info([
            {
                site: "Lichess",
                player: "acc1",
                data: [
                    game("2026-01-12", 1500),
                    game("2026-01-10", 1500),
                    game("2026-01-11", 0), // excluded: elo <= 0
                    game("2026-01-13", 1500, BLITZ), // excluded: time control mismatch
                ],
            },
            {
                site: "Chess.com",
                player: "acc2",
                data: [game("2026-01-11", 1600)], // different site: excluded
            },
        ]);

        const dates = collectRatingDates(fixture, {
            website: "Lichess",
            account: "acc1",
            timeControl: "rapid",
        });

        expect(dates).toEqual([date("2026-01-10"), date("2026-01-12")]);
    });

    it("keeps all websites/accounts when null, and treats 'All accounts' as a wildcard", () => {
        const fixture = info([
            { site: "Lichess", player: "acc1", data: [game("2026-01-10", 1500)] },
            { site: "Chess.com", player: "acc2", data: [game("2026-01-10", 1500)] },
        ]);

        expect(
            collectRatingDates(fixture, {
                website: null,
                account: "All accounts",
                timeControl: null,
            }),
        ).toEqual([date("2026-01-10")]);
    });
});

describe("filterGamesInRange", () => {
    it("includes games on rangeStart and rangeEnd", () => {
        const fixture = info([
            {
                site: "Lichess",
                player: "acc1",
                data: [
                    game("2026-01-09", 1500),
                    game("2026-01-10", 1500),
                    game("2026-01-20", 1500),
                    game("2026-01-21", 1500),
                ],
            },
        ]);

        const games = filterGamesInRange(fixture, {
            website: null,
            account: "All accounts",
            timeControl: null,
            rangeStart: date("2026-01-10"),
            rangeEnd: date("2026-01-20"),
        });

        expect(games.map((g) => g.date)).toEqual(["2026-01-10", "2026-01-20"]);
    });
});

describe("buildRatingSeries", () => {
    it("keeps the max elo per date and sorts by date", () => {
        const series = buildRatingSeries([
            game("2026-01-12", 1500),
            game("2026-01-10", 1490),
            game("2026-01-10", 1510),
            game("2026-01-12", 1480),
        ]);

        expect(series).toEqual([
            { date: date("2026-01-10"), player_elo: 1510 },
            { date: date("2026-01-12"), player_elo: 1500 },
        ]);
    });
});

describe("summarizeRatings", () => {
    it("returns empty summary for no points", () => {
        expect(summarizeRatings([])).toEqual({
            first: undefined,
            last: undefined,
            peak: 0,
            change: 0,
        });
    });

    it("returns a single point unchanged", () => {
        const series = [{ date: date("2026-01-10"), player_elo: 1500 }];
        expect(summarizeRatings(series)).toEqual({
            first: series[0],
            last: series[0],
            peak: 1500,
            change: 0,
        });
    });

    it("computes first/last/peak/change", () => {
        const series = [
            { date: date("2026-01-10"), player_elo: 1500 },
            { date: date("2026-01-12"), player_elo: 1520 },
            { date: date("2026-01-15"), player_elo: 1490 },
        ];
        expect(summarizeRatings(series)).toEqual({
            first: series[0],
            last: series[2],
            peak: 1520,
            change: -10,
        });
    });
});

describe("chartDataWithGaps", () => {
    it("inserts a null point when the gap exceeds 183 days", () => {
        const series = [
            { date: date("2026-01-01"), player_elo: 1500 },
            { date: date("2026-12-31"), player_elo: 1510 }, // >183 days later
        ];
        expect(chartDataWithGaps(series)).toEqual([
            { date: date("2026-01-01"), player_elo: 1500 },
            { date: date("2026-12-31") - 1, player_elo: null },
            { date: date("2026-12-31"), player_elo: 1510 },
        ]);
    });

    it("does not insert a null point at exactly 183 days", () => {
        const series = [
            { date: date("2026-01-01"), player_elo: 1500 },
            { date: date("2026-01-01") + 183 * 86400000, player_elo: 1510 },
        ];
        expect(chartDataWithGaps(series)).toEqual(series);
    });
});

describe("playerEloDomain", () => {
    it("returns null for an empty series", () => {
        expect(playerEloDomain([])).toBeNull();
    });

    it("floors/ceils to 50", () => {
        const series = [
            { date: date("2026-01-10"), player_elo: 1491 },
            { date: date("2026-01-12"), player_elo: 1524 },
        ];
        expect(playerEloDomain(series)).toEqual([1450, 1550]);
    });
});

import dayjs from "dayjs";
import type { PlayerGameInfo, StatsData } from "@/bindings";
import { getTimeControl } from "@/utils/timeControl";

export type RatingPoint = { date: number; player_elo: number };
export type ChartPoint = { date: number; player_elo: number | null };
export type RatingSummary = {
    first?: RatingPoint;
    last?: RatingPoint;
    peak: number;
    change: number;
};

export interface RatingFilters {
    website: string | null;
    account: string | null;
    timeControl: string | null;
}

export interface RatingRangeFilters extends RatingFilters {
    rangeStart: number;
    rangeEnd: number;
}

const GAP_THRESHOLD_MS = 183 * 86400000;

function parseGameDate(game: StatsData): number {
    return dayjs(game.date, "YYYY-MM-DD", true).valueOf();
}

function matchesGame(game: StatsData, filters: RatingFilters): boolean {
    return (
        game.player_elo > 0 &&
        (!filters.timeControl ||
            filters.timeControl === "any" ||
            getTimeControl(filters.website, game.time_control) === filters.timeControl)
    );
}

function matchesSiteAndAccount(site: string, player: string, filters: RatingFilters): boolean {
    return (
        (!filters.website || site === filters.website) &&
        (filters.account === "All accounts" || player === filters.account)
    );
}

export function collectRatingDates(info: PlayerGameInfo, filters: RatingFilters): number[] {
    return Array.from(
        new Set(
            info.site_stats_data
                .filter((siteStats) =>
                    matchesSiteAndAccount(siteStats.site, siteStats.player, filters),
                )
                .flatMap((siteStats) => siteStats.data)
                .filter((game) => matchesGame(game, filters))
                .map(parseGameDate)
                .filter(Number.isFinite),
        ),
    ).sort((a, b) => a - b);
}

export function filterGamesInRange(info: PlayerGameInfo, filters: RatingRangeFilters): StatsData[] {
    return info.site_stats_data
        .filter((siteStats) => matchesSiteAndAccount(siteStats.site, siteStats.player, filters))
        .flatMap((siteStats) => siteStats.data)
        .filter((game) => matchesGame(game, filters))
        .filter((game) => {
            const gameDate = parseGameDate(game);
            return gameDate >= filters.rangeStart && gameDate <= filters.rangeEnd;
        });
}

export function buildRatingSeries(filteredGames: StatsData[]): RatingPoint[] {
    const map = new Map<number, RatingPoint>();
    for (const game of filteredGames) {
        const date = parseGameDate(game);
        const existing = map.get(date);
        if (!existing || existing.player_elo < game.player_elo) {
            map.set(date, { date, player_elo: game.player_elo });
        }
    }
    return Array.from(map.values()).sort((a, b) => a.date - b.date);
}

export function summarizeRatings(series: RatingPoint[]): RatingSummary {
    const first = series[0];
    const last = series.at(-1);
    const peak = series.reduce((max, point) => Math.max(max, point.player_elo), 0);
    const change = first && last ? last.player_elo - first.player_elo : 0;
    return { first, last, peak, change };
}

export function chartDataWithGaps(series: RatingPoint[]): ChartPoint[] {
    return series.flatMap((point, index) =>
        index > 0 && point.date - series[index - 1].date > GAP_THRESHOLD_MS
            ? [{ date: point.date - 1, player_elo: null }, point]
            : [point],
    );
}

export function playerEloDomain(series: RatingPoint[]): [number, number] | null {
    if (series.length === 0) return null;
    return series.reduce<[number, number]>(
        ([min, max], { player_elo }) => [
            Math.floor(Math.min(min, player_elo) / 50) * 50,
            Math.ceil(Math.max(max, player_elo) / 50) * 50,
        ],
        [Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY],
    );
}

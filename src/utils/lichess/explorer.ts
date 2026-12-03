import { z } from "zod";

const lichessVariant = z.enum([
    "standard",
    "chess960",
    "crazyhouse",
    "antichess",
    "atomic",
    "horde",
    "kingOfTheHill",
    "racingKings",
    "threeCheck",
    "fromPosition",
]);

const lichessGameSpeed = z.enum([
    "ultraBullet",
    "bullet",
    "blitz",
    "rapid",
    "classical",
    "correspondence",
]);
export type LichessGameSpeed = z.infer<typeof lichessGameSpeed>;

export type LichessRating = 0 | 1000 | 1200 | 1400 | 1600 | 1800 | 2000 | 2200 | 2500;

export const lichessGamesOptionsSchema = z.object({
    //https://lichess.org/api#tag/Opening-Explorer/operation/openingExplorerLichess
    variant: lichessVariant.optional(),
    speeds: z.array(lichessGameSpeed).optional(),
    ratings: z
        .array(
            z.union([
                z.literal(0),
                z.literal(1000),
                z.literal(1200),
                z.literal(1400),
                z.literal(1600),
                z.literal(1800),
                z.literal(2000),
                z.literal(2200),
                z.literal(2500),
            ]),
        )
        .optional(),
    since: z.coerce.date().optional(),
    until: z.coerce.date().optional(),
    moves: z.number().min(0).optional(),
    topGames: z.number().min(0).optional(),
    recentGames: z.number().min(0).optional(),
    player: z.string().optional(),
    color: z.enum(["white", "black"]),
});

export type LichessGamesOptions = z.infer<typeof lichessGamesOptionsSchema>;

function formatLichessDate(date: Date): string {
    return `${date.getFullYear()}-${(date.getMonth() + 1).toString().padStart(2, "0")}`;
}

function formatMasterDate(date: Date): string {
    return date.getFullYear().toString();
}

function appendValue(params: URLSearchParams, name: string, value: string | undefined): void {
    if (value) params.append(name, value);
}

function appendList(
    params: URLSearchParams,
    name: string,
    values: readonly string[] | undefined,
): void {
    if (values && values.length > 0) params.append(name, values.join(","));
}

function appendCount(
    params: URLSearchParams,
    name: string,
    value: number | undefined,
    max: number,
): void {
    if (value !== undefined && 0 <= value && value <= max) {
        params.append(name, value.toString());
    }
}

export const masterOptionsSchema = z.object({
    //https://lichess.org/api#tag/Opening-Explorer/operation/openingExplorerMaster
    since: z.coerce.date().optional(),
    until: z.coerce.date().optional(),
    moves: z.number().min(0).optional(),
    topGames: z.number().min(0).optional(),
});

export type MasterGamesOptions = z.infer<typeof masterOptionsSchema>;

export function getLichessGamesQueryParams(
    fen: string,
    options: LichessGamesOptions | undefined,
): string {
    const params = new URLSearchParams();
    params.append("fen", fen);

    if (options) {
        if (options.player && options.color) {
            params.append("player", options.player);
            params.append("color", options.color);
        }
        appendLichessGamesOptions(options, params);
    }
    return params.toString();
}

function appendLichessGamesOptions(options: LichessGamesOptions, params: URLSearchParams): void {
    appendValue(params, "variant", options.variant);
    appendList(params, "speeds", options.speeds);
    appendList(params, "ratings", options.ratings?.map(String));
    if (options.since) params.append("since", formatLichessDate(options.since));
    if (options.until) params.append("until", formatLichessDate(options.until));
    appendCount(params, "moves", options.moves, Number.MAX_SAFE_INTEGER);
    appendCount(params, "topGames", options.topGames, 4);
    appendCount(params, "recentGames", options.recentGames, 4);
}

export function getMasterGamesQueryParams(
    fen: string,
    options: MasterGamesOptions | undefined,
): string {
    const queryParams = new URLSearchParams();
    queryParams.append("fen", fen);
    if (options) {
        if (options.since) queryParams.append("since", formatMasterDate(options.since));
        if (options.until) queryParams.append("until", formatMasterDate(options.until));
        appendCount(queryParams, "moves", options.moves, Number.MAX_SAFE_INTEGER);
        appendCount(queryParams, "topGames", options.topGames, 15);
    }
    return queryParams.toString();
}

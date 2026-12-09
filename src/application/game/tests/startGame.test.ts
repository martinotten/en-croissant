import { INITIAL_FEN } from "chessops/fen";
import { describe, expect, it, vi } from "vitest";
import { ms } from "@/domain/time/timeControl";
import {
    type StartGameDependencies,
    type StartGameInput,
    type StartGamePort,
    type StartedGameState,
    startGame,
} from "../startGame";

const human = {
    type: "human" as const,
    name: "Alice",
    timeControl: { milliseconds: ms(180_000), increment: ms(2_000) },
};
const engine = {
    type: "engine" as const,
    name: "Stockfish",
    path: "/engines/stockfish",
    elo: 2800,
    go: { t: "Depth" as const, c: 18 },
    settings: [
        { name: "Threads", value: 4 },
        { name: "MultiPV", value: 3 },
        { name: "Hash", value: null },
    ],
};
const state: StartedGameState = {
    initialFen: "custom fen",
    moves: [{ uci: "e2e4", clock: BigInt(100_000) }],
    whiteTime: BigInt(100_000),
    blackTime: null,
    whitePlayer: "Alice",
    blackPlayer: "Stockfish",
};

function input(overrides: Partial<StartGameInput> = {}): StartGameInput {
    return {
        activeTabId: "tab-1",
        color: "white",
        first: human,
        second: engine,
        initialFen: "custom fen",
        initialMoves: ["e2e4"],
        openingBook: { enabled: true, path: "/books/openings.bin", maxPly: 0 },
        ...overrides,
    };
}

describe("startGame", () => {
    it("builds a typed request, starts the backend game, and returns presentation updates", async () => {
        const port: StartGamePort = {
            start: vi.fn<StartGamePort["start"]>().mockResolvedValue(state),
        };
        const result = await startGame(input(), port, {
            now: () => new Date("2024-05-06T07:08:09.000Z"),
        });

        expect(port.start).toHaveBeenCalledExactlyOnceWith("tab-1-game", {
            white: { type: "human", name: "Alice" },
            black: {
                type: "engine",
                name: "Stockfish",
                path: "/engines/stockfish",
                options: [
                    { name: "Threads", value: "4" },
                    { name: "Hash", value: "" },
                ],
                go: { t: "Depth", c: 18 },
            },
            whiteTimeControl: { initialTime: 180_000, increment: 2_000 },
            blackTimeControl: null,
            initialFen: "custom fen",
            initialMoves: ["e2e4"],
            openingBook: { path: "/books/openings.bin", maxPly: 1 },
        });
        expect(result).toMatchObject({
            gameId: "tab-1-game",
            tabName: "Alice vs. Stockfish",
            headers: {
                white: "Alice",
                black: "Stockfish",
                event: "Player vs Engine",
                site: "En Croissant",
                date: "2024.05.06",
                time: "07:08:09",
                orientation: "white",
                black_elo: 2800,
                white_time_control: "180+2",
                black_time_control: "-",
                fen: "custom fen",
            },
        });
        expect(Object.hasOwn(result.headers, "time_control")).toBe(true);
        const mergedHeaders = Object.assign({ time_control: "3+2" }, result.headers);
        expect(mergedHeaders.time_control).toBeUndefined();
    });

    it("assigns colors deterministically and disables an incomplete opening-book setting", async () => {
        const port: StartGamePort = {
            start: vi.fn<StartGamePort["start"]>().mockResolvedValue(state),
        };
        const result = await startGame(
            input({ color: "random", openingBook: { enabled: true, path: null, maxPly: 4 } }),
            port,
            { random: () => 0.75 },
        );

        expect(result.players).toEqual({ white: human, black: engine });
        expect(port.start).toHaveBeenCalledWith(
            "tab-1-game",
            expect.objectContaining({ openingBook: null }),
        );
    });

    it("puts the first opponent on black when the coin does not land above a half", async () => {
        const start = () => ({ start: vi.fn<StartGamePort["start"]>(async () => state) });

        // 0.5 is not strictly greater than 0.5, so `first` goes to black
        const coin = await startGame(input({ color: "random" }), start(), { random: () => 0.5 });
        expect(coin.players).toEqual({ white: engine, black: human });

        const low = await startGame(input({ color: "random" }), start(), { random: () => 0.25 });
        expect(low.players).toEqual({ white: engine, black: human });
    });

    it("honours an explicit black colour", async () => {
        const port = { start: vi.fn<StartGamePort["start"]>(async () => state) };

        const result = await startGame(input({ color: "black" }), port);

        expect(result.players).toEqual({ white: engine, black: human });
    });

    it("falls back to default names, an empty path and no options", async () => {
        const port = { start: vi.fn<StartGamePort["start"]>(async () => state) };

        await startGame(
            input({
                first: { type: "human" },
                second: { type: "engine", elo: 2500, go: { t: "Infinite" as const } },
            }),
            port,
        );

        const config = vi.mocked(port.start).mock.calls[0][1];
        expect(config.white).toEqual({ type: "human", name: "Player" });
        expect(config.black).toMatchObject({
            type: "engine",
            name: "Engine",
            path: "",
            options: [],
        });
    });

    it("drops the initial fen when it is the standard start", async () => {
        const port = { start: vi.fn<StartGamePort["start"]>(async () => state) };

        await startGame(input({ initialFen: INITIAL_FEN }), port);

        expect(port.start).toHaveBeenCalledWith(
            "tab-1-game",
            expect.objectContaining({ initialFen: null }),
        );
    });

    it("rejects when the start-game port fails without fabricating a started state", async () => {
        const failure = new Error("backend unavailable");
        const port: StartGamePort = {
            start: vi.fn<StartGamePort["start"]>().mockRejectedValue(failure),
        };
        const onStarting = vi.fn<NonNullable<StartGameDependencies["onStarting"]>>();

        await expect(startGame(input(), port, { onStarting })).rejects.toBe(failure);
        expect(onStarting).toHaveBeenCalledExactlyOnceWith("tab-1-game", {
            white: human,
            black: engine,
        });
    });

    it("publishes assigned players before invoking the backend and reads header time afterward", async () => {
        const order: string[] = [];
        const port: StartGamePort = {
            start: vi.fn<StartGamePort["start"]>(async () => {
                order.push("backend");
                return state;
            }),
        };

        await startGame(input(), port, {
            onStarting: () => order.push("starting"),
            now: () => {
                order.push("clock");
                return new Date("2024-05-06T07:08:09.000Z");
            },
        });

        expect(order).toEqual(["starting", "backend", "clock"]);
    });
});

describe("startGame headers", () => {
    const port = () => ({ start: vi.fn<StartGamePort["start"]>(async () => state) });
    const run = async (overrides: Partial<StartGameInput> = {}) =>
        (
            await startGame(input(overrides), port(), {
                now: () => new Date("2024-05-06T07:08:09.000Z"),
            })
        ).headers;

    it("labels two humans as a player match without engine ratings", async () => {
        const headers = await run({ first: human, second: { ...human, name: "Bob" } });

        expect(headers.event).toBe("Player Match");
        expect(headers.time_control).toBe("180+2");
        expect(headers).not.toHaveProperty("white_elo");
        expect(headers).not.toHaveProperty("black_elo");
    });

    it("labels two engines as an engine match with both ratings", async () => {
        const second = { ...engine, name: "Leela", elo: 2700, go: { t: "Infinite" as const } };
        const headers = await run({ first: engine, second });

        expect(headers.event).toBe("Engine Match");
        expect(headers.white_elo).toBe(2800);
        expect(headers.black_elo).toBe(2700);
        expect(headers.orientation).toBe("white");
    });

    it("turns the board when the only engine plays white", async () => {
        const headers = await run({ first: engine, second: { ...human, name: "Bob" } });

        expect(headers.event).toBe("Player vs Engine");
        expect(headers.orientation).toBe("black");
    });

    it("splits differing time controls and omits a shared one", async () => {
        const headers = await run({
            first: human,
            second: { type: "human", name: "Bob", timeControl: { milliseconds: ms(60_000) } },
        });

        expect(headers.time_control).toBeUndefined();
        expect(headers.white_time_control).toBe("180+2");
        expect(headers.black_time_control).toBe("60");
    });

    it("omits the time control entirely when none is configured", async () => {
        const headers = await run({
            first: { type: "human", name: "Alice" },
            second: { type: "human", name: "Bob" },
        });

        expect(headers.time_control).toBeUndefined();
        expect(headers.white_time_control).toBeUndefined();
        expect(headers.black_time_control).toBeUndefined();
        // the shared "-" control still writes an explicit undefined
        expect(Object.hasOwn(headers, "time_control")).toBe(true);
    });
});

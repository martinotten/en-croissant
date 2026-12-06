import { describe, expect, it, vi } from "vitest";
import {
    type LiveGameCallbacks,
    type LiveGameClockTimes,
    type LiveGameDependencies,
    type LiveGameEventsPort,
    type LiveGameMove,
    type LiveGameMoveUpdate,
    type LiveGameSnapshotResult,
    gameResultOutcome,
    startLiveGame,
} from "../liveGame";

type Listener<T> = (event: T) => void;

function makeEvents(
    snapshot: LiveGameSnapshotResult = {
        ok: true,
        snapshot: {
            moves: [],
            whiteTime: BigInt(60_000),
            blackTime: null,
            status: "playing",
        },
    },
) {
    const moves: Listener<LiveGameMoveUpdate>[] = [];
    const clocks: Listener<LiveGameClockTimes & { gameId: string }>[] = [];
    const gameOvers: Array<
        Listener<{
            gameId: string;
            moves: LiveGameMove[];
            result: { type: "whiteWins" | "blackWins" | "draw" };
        }>
    > = [];
    const removers = [vi.fn<() => void>(), vi.fn<() => void>(), vi.fn<() => void>()];
    const events: LiveGameEventsPort = {
        onMove: vi.fn<LiveGameEventsPort["onMove"]>((listener) => {
            moves.push(listener);
            return Promise.resolve(removers[0]);
        }),
        onClock: vi.fn<LiveGameEventsPort["onClock"]>((listener) => {
            clocks.push(listener);
            return Promise.resolve(removers[1]);
        }),
        onGameOver: vi.fn<LiveGameEventsPort["onGameOver"]>((listener) => {
            gameOvers.push(listener);
            return Promise.resolve(removers[2]);
        }),
        readSnapshot: vi.fn<LiveGameEventsPort["readSnapshot"]>().mockResolvedValue(snapshot),
    };
    return { events, moves, clocks, gameOvers, removers };
}

function makeTimers() {
    let next = 0;
    let time = 0;
    const pending = new Map<number, { at: number; callback: () => void }>();
    return {
        port: {
            set: vi.fn<(delay: number, callback: () => void) => unknown>((delay, callback) => {
                const id = ++next;
                pending.set(id, { at: time + delay, callback });
                return id;
            }),
            clear: vi.fn<(handle: unknown) => void>((handle) => {
                if (typeof handle === "number") pending.delete(handle);
            }),
        },
        advance(ms: number) {
            time += ms;
            while (true) {
                const due = [...pending.entries()]
                    .filter(([, timer]) => timer.at <= time)
                    .sort((a, b) => a[1].at - b[1].at)[0];
                if (!due) return;
                pending.delete(due[0]);
                due[1].callback();
            }
        },
        pendingCount: () => pending.size,
    };
}

function makeCallbacks(): LiveGameCallbacks {
    return {
        syncMoves: vi.fn<LiveGameCallbacks["syncMoves"]>(),
        updateClocks: vi.fn<LiveGameCallbacks["updateClocks"]>(),
        playPremove: vi.fn<LiveGameCallbacks["playPremove"]>(),
        finish: vi.fn<LiveGameCallbacks["finish"]>(),
    };
}

function setup(snapshot?: LiveGameSnapshotResult) {
    const events = makeEvents(snapshot);
    const timers = makeTimers();
    const callbacks = makeCallbacks();
    const deps: LiveGameDependencies = { events: events.events, timers: timers.port, callbacks };
    const dispose = startLiveGame("game-1", deps);
    return { ...events, timers, callbacks, dispose };
}

const move = (uci: string): LiveGameMove => ({ uci, clock: BigInt(30_000) });

describe("startLiveGame", () => {
    it("restores a playing snapshot by syncing its moves and clocks without finishing", async () => {
        const { callbacks, events } = setup({
            ok: true,
            snapshot: {
                moves: [move("e2e4")],
                whiteTime: BigInt(42_000),
                blackTime: BigInt(38_000),
                status: "playing",
            },
        });
        await Promise.resolve();

        expect(events.readSnapshot).toHaveBeenCalledExactlyOnceWith("game-1");
        expect(callbacks.syncMoves).toHaveBeenCalledExactlyOnceWith([move("e2e4")]);
        expect(callbacks.updateClocks).toHaveBeenCalledExactlyOnceWith({
            whiteTime: BigInt(42_000),
            blackTime: BigInt(38_000),
        });
        expect(callbacks.finish).not.toHaveBeenCalled();
    });

    it("keeps the most recent matching move update and plays a premove after the throttle", async () => {
        const { moves, callbacks, timers } = setup();
        await Promise.resolve();
        moves[0]({
            gameId: "another-game",
            moves: [move("a2a3")],
            whiteTime: null,
            blackTime: null,
        });
        moves[0]({
            gameId: "game-1",
            moves: [move("e2e4")],
            whiteTime: BigInt(50_000),
            blackTime: BigInt(55_000),
        });
        moves[0]({
            gameId: "game-1",
            moves: [move("e2e4"), move("e7e5")],
            whiteTime: BigInt(49_000),
            blackTime: BigInt(55_000),
        });

        timers.advance(149);
        expect(callbacks.syncMoves).toHaveBeenCalledTimes(1); // startup snapshot only
        timers.advance(1);
        expect(callbacks.syncMoves).toHaveBeenLastCalledWith([move("e2e4"), move("e7e5")]);
        expect(callbacks.updateClocks).toHaveBeenLastCalledWith({
            gameId: "game-1",
            moves: [move("e2e4"), move("e7e5")],
            whiteTime: BigInt(49_000),
            blackTime: BigInt(55_000),
        });
        expect(callbacks.playPremove).toHaveBeenCalledOnce();
    });

    it("cancels a pending move batch on game over and applies final moves and outcome immediately", async () => {
        const { moves, gameOvers, callbacks, timers } = setup();
        await Promise.resolve();
        moves[0]({
            gameId: "game-1",
            moves: [move("e2e4")],
            whiteTime: null,
            blackTime: null,
        });
        gameOvers[0]({
            gameId: "game-1",
            moves: [move("e2e4"), move("e7e5")],
            result: { type: "blackWins" },
        });

        expect(callbacks.syncMoves).toHaveBeenLastCalledWith([move("e2e4"), move("e7e5")]);
        expect(callbacks.finish).toHaveBeenCalledExactlyOnceWith("0-1");
        timers.advance(150);
        expect(callbacks.playPremove).not.toHaveBeenCalled();
        expect(callbacks.syncMoves).toHaveBeenCalledTimes(2); // snapshot and final event
    });

    it("unlistens and cancels pending callbacks when disposed", async () => {
        const { moves, removers, callbacks, timers, dispose } = setup();
        moves[0]({
            gameId: "game-1",
            moves: [move("e2e4")],
            whiteTime: null,
            blackTime: null,
        });
        await dispose();
        timers.advance(1_000);

        expect(removers.every((remove) => remove.mock.calls.length === 1)).toBe(true);
        expect(callbacks.syncMoves).not.toHaveBeenCalled();
        expect(callbacks.playPremove).not.toHaveBeenCalled();
        expect(timers.pendingCount()).toBe(0);
    });

    it("removes every resolved listener even when one registration rejects", async () => {
        const { events, removers } = makeEvents();
        events.onMove = vi
            .fn<LiveGameEventsPort["onMove"]>()
            .mockRejectedValue(new Error("move listener unavailable"));
        const dispose = startLiveGame("game-1", {
            events,
            timers: makeTimers().port,
            callbacks: makeCallbacks(),
        });

        await expect(dispose()).resolves.toBeUndefined();
        expect(removers[0]).not.toHaveBeenCalled();
        expect(removers[1]).toHaveBeenCalledOnce();
        expect(removers[2]).toHaveBeenCalledOnce();
    });
});

describe("gameResultOutcome", () => {
    it("maps the three outcomes to pgn results", () => {
        expect(gameResultOutcome({ type: "whiteWins" })).toBe("1-0");
        expect(gameResultOutcome({ type: "blackWins" })).toBe("0-1");
        expect(gameResultOutcome({ type: "draw" })).toBe("1/2-1/2");
    });
});

describe("startLiveGame edge cases", () => {
    it("does nothing when the snapshot cannot be read", async () => {
        const { callbacks } = setup({ ok: false, error: "unavailable" });
        await Promise.resolve();

        expect(callbacks.syncMoves).not.toHaveBeenCalled();
        expect(callbacks.finish).not.toHaveBeenCalled();
    });

    it("finishes an already finished snapshot with its result", async () => {
        const { callbacks } = setup({
            ok: true,
            snapshot: {
                moves: [move("e2e4")],
                whiteTime: null,
                blackTime: null,
                status: { finished: { result: { type: "whiteWins" } } },
            },
        });
        await Promise.resolve();

        expect(callbacks.finish).toHaveBeenCalledExactlyOnceWith("1-0");
    });

    it("ignores clock updates for other games or after disposal", async () => {
        const { clocks, callbacks, dispose } = setup();
        await Promise.resolve();
        vi.mocked(callbacks.updateClocks).mockClear();

        clocks[0]({ gameId: "another-game", whiteTime: null, blackTime: null });
        expect(callbacks.updateClocks).not.toHaveBeenCalled();

        clocks[0]({ gameId: "game-1", whiteTime: BigInt(1000), blackTime: null });
        expect(callbacks.updateClocks).toHaveBeenCalledOnce();

        await dispose();
        vi.mocked(callbacks.updateClocks).mockClear();
        clocks[0]({ gameId: "game-1", whiteTime: BigInt(2000), blackTime: null });
        expect(callbacks.updateClocks).not.toHaveBeenCalled();
    });

    it("flushes a move batch once and disposes only once", async () => {
        const { moves, callbacks, timers, removers, dispose } = setup();
        await Promise.resolve();
        vi.mocked(callbacks.syncMoves).mockClear();
        moves[0]({ gameId: "game-1", moves: [move("e2e4")], whiteTime: null, blackTime: null });

        timers.advance(150);

        expect(callbacks.syncMoves).toHaveBeenCalledExactlyOnceWith([move("e2e4")]);
        expect(callbacks.playPremove).toHaveBeenCalledOnce();

        await dispose();
        await expect(dispose()).resolves.toBeUndefined();
        // the second dispose must not unlisten a second time
        expect(removers.every((remove) => remove.mock.calls.length === 1)).toBe(true);
    });

    it("ignores move updates that belong to another game", async () => {
        const { moves, callbacks, timers } = setup();
        await Promise.resolve();
        vi.mocked(callbacks.syncMoves).mockClear();

        moves[0]({
            gameId: "another-game",
            moves: [move("a2a3")],
            whiteTime: BigInt(1000),
            blackTime: null,
        });
        timers.advance(1_000);

        expect(callbacks.syncMoves).not.toHaveBeenCalled();
        expect(timers.pendingCount()).toBe(0);
    });

    it("ignores game-over events that belong to another game", async () => {
        const { gameOvers, callbacks, timers } = setup();
        await Promise.resolve();
        vi.mocked(callbacks.syncMoves).mockClear();

        gameOvers[0]({
            gameId: "another-game",
            moves: [move("a2a3")],
            result: { type: "draw" },
        });
        timers.advance(1_000);

        expect(callbacks.syncMoves).not.toHaveBeenCalled();
        expect(callbacks.finish).not.toHaveBeenCalled();
    });

    it("clears the throttled move timer when it is disposed", async () => {
        const { moves, timers, dispose } = setup();
        await Promise.resolve();
        moves[0]({ gameId: "game-1", moves: [move("e2e4")], whiteTime: null, blackTime: null });

        await dispose();

        expect(timers.port.clear).toHaveBeenCalledWith(1);
    });

    it("clears the premove timer so a disposed game never plays it", async () => {
        const { moves, callbacks, timers, dispose } = setup();
        await Promise.resolve();
        moves[0]({ gameId: "game-1", moves: [move("e2e4")], whiteTime: null, blackTime: null });
        timers.advance(150);
        expect(callbacks.playPremove).toHaveBeenCalledOnce();
        vi.mocked(callbacks.playPremove).mockClear();

        await dispose();
        timers.advance(1_000);

        expect(timers.port.clear).toHaveBeenCalledWith(2);
        expect(callbacks.playPremove).not.toHaveBeenCalled();
    });
});

import { beforeEach, describe, expect, it, vi } from "vitest";
import { commands } from "@/bindings";
import {
    type Engine,
    engineSchema,
    getBestMoves,
    killEngine,
    type LocalEngine,
    requiredEngineSettings,
    stopEngine,
} from "../engines";

vi.mock("@/bindings", () => ({
    commands: {
        stopEngine: vi.fn<typeof commands.stopEngine>(),
        killEngine: vi.fn<typeof commands.killEngine>(),
        getBestMoves: vi.fn<typeof commands.getBestMoves>(),
    },
}));

vi.mock("@tauri-apps/plugin-log", () => ({
    error: vi.fn<(message: string) => Promise<void>>(() => Promise.resolve()),
}));

vi.mock("@/adapters/feedback/mantineFeedback", () => ({
    mantineFeedback: {
        show: vi.fn<() => void>(),
        update: vi.fn<() => void>(),
        fail: vi.fn<() => void>(),
    },
}));

const local = {
    type: "local",
    id: "engine-1",
    name: "Stockfish",
    version: "16",
    path: "/usr/bin/stockfish",
};

const options = {
    fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1",
    moves: [],
    extraOptions: [],
};

const remote = {
    type: "lichess",
    id: "remote-1",
    name: "Lichess cloud",
    url: "https://lichess.org/api/cloud-eval",
};

describe("engineSchema", () => {
    it("parses a local engine and generates a missing id", () => {
        const engine = engineSchema.parse({
            type: "local",
            name: "Stockfish",
            version: "16",
            path: "/opt/stockfish",
        }) as LocalEngine;

        expect(engine.type).toBe("local");
        expect(engine.id).toMatch(/^[0-9a-f-]{36}$/);
        expect(engine.settings).toBeUndefined();
    });

    it("keeps the optional local fields", () => {
        const engine = engineSchema.parse({
            ...local,
            image: "stockfish.png",
            elo: 3500,
            go: { t: "Depth", c: 20 },
            settings: [{ name: "Threads", value: 4 }],
        }) as LocalEngine;

        expect(engine).toMatchObject({
            elo: 3500,
            go: { t: "Depth", c: 20 },
            settings: [{ name: "Threads", value: 4 }],
        });
    });

    it("parses a remote engine", () => {
        const engine = engineSchema.parse(remote) as Engine;

        expect(engine).toMatchObject({ type: "lichess", url: remote.url });
    });

    it("rejects an unknown go mode and engine type", () => {
        expect(engineSchema.safeParse({ ...local, go: { t: "Score" } }).success).toBe(false);
        expect(engineSchema.safeParse({ ...remote, type: "chessbase" }).success).toBe(false);
    });

    it("lists the settings every engine needs", () => {
        expect(requiredEngineSettings).toEqual(["MultiPV", "Threads", "Hash"]);
    });
});

describe("engine commands", () => {
    const engine = engineSchema.parse(local) as LocalEngine;

    beforeEach(() => {
        vi.resetAllMocks();
    });

    it("stops an engine", async () => {
        vi.mocked(commands.stopEngine).mockResolvedValue({ status: "ok", data: null });

        await expect(stopEngine(engine, "tab-1")).resolves.toBeUndefined();
        expect(commands.stopEngine).toHaveBeenCalledExactlyOnceWith("engine-1", "tab-1");
    });

    it("kills an engine", async () => {
        vi.mocked(commands.killEngine).mockResolvedValue({ status: "ok", data: null });

        await expect(killEngine(engine, "tab-1")).resolves.toBeUndefined();
        expect(commands.killEngine).toHaveBeenCalledExactlyOnceWith("engine-1", "tab-1");
    });

    it("throws when stopping fails", async () => {
        vi.mocked(commands.stopEngine).mockResolvedValue({ status: "error", error: "nope" });
        vi.spyOn(console, "error").mockImplementation(() => {});

        await expect(stopEngine(engine, "tab-1")).rejects.toThrow("nope");
    });

    it("requests the best moves of the engine", async () => {
        const result = [1, []] as [number, never[]];
        vi.mocked(commands.getBestMoves).mockResolvedValue({ status: "ok", data: result });

        await expect(getBestMoves(engine, "tab-1", { t: "Infinite" }, options, 7)).resolves.toBe(
            result,
        );
        expect(commands.getBestMoves).toHaveBeenCalledWith(
            "engine-1",
            "/usr/bin/stockfish",
            "tab-1",
            { t: "Infinite" },
            options,
            7,
        );
    });

    it("returns null when the engine has no moves", async () => {
        vi.mocked(commands.getBestMoves).mockResolvedValue({ status: "ok", data: null });

        await expect(
            getBestMoves(engine, "tab-1", { t: "Infinite" }, options, 7),
        ).resolves.toBeNull();
    });
});

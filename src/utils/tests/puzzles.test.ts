import type { PuzzleDatabaseInfo } from "@/bindings";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { getPuzzlesDir, readDir, resolve, getPuzzleDbInfo } = vi.hoisted(() => ({
    getPuzzlesDir: vi.fn<() => Promise<string>>(),
    readDir: vi.fn<() => Promise<{ name?: string }[]>>(),
    resolve: vi.fn<(directory: string, name: string) => Promise<string>>(),
    getPuzzleDbInfo: vi.fn<() => Promise<LookupResult>>(),
}));

vi.mock("@/utils/directories", () => ({ getPuzzlesDir }));
vi.mock("@tauri-apps/plugin-fs", () => ({ readDir }));
vi.mock("@tauri-apps/api/path", () => ({ resolve }));
vi.mock("@/bindings", () => ({ commands: { getPuzzleDbInfo } }));
vi.mock("@tauri-apps/plugin-log", () => ({
    error: vi.fn<(message: string) => Promise<void>>(),
}));
vi.mock("@/adapters/feedback/mantineFeedback", () => ({
    mantineFeedback: { show: vi.fn<(id: unknown, notification: unknown) => void>() },
}));

import { getPuzzleDatabases } from "../puzzles";

type LookupResult =
    | { status: "ok"; data: PuzzleDatabaseInfo | null }
    | { status: "error"; error: string };

const DATABASE: PuzzleDatabaseInfo = {
    title: "Standard",
    description: "Lichess standard puzzles",
    puzzleCount: 100,
    storageSize: BigInt(2048),
    path: "/puzzles/standard.duckdb",
};

describe("getPuzzleDatabases", () => {
    beforeEach(() => {
        getPuzzlesDir.mockResolvedValue("/puzzles");
        resolve.mockImplementation(async (dir: string, name: string) => `${dir}/${name}`);
        getPuzzleDbInfo.mockResolvedValue({ status: "ok", data: DATABASE });
    });

    afterEach(() => {
        vi.resetAllMocks();
    });

    it("reads the database files of the puzzles directory", async () => {
        readDir.mockResolvedValue([{ name: "standard.duckdb" }]);

        await getPuzzleDatabases();

        expect(readDir).toHaveBeenCalledWith("/puzzles");
        expect(resolve).toHaveBeenCalledWith("/puzzles", "standard.duckdb");
        expect(getPuzzleDbInfo).toHaveBeenCalledWith("/puzzles/standard.duckdb");
    });

    it("returns the info of every matching file", async () => {
        readDir.mockResolvedValue([{ name: "standard.duckdb" }, { name: "extra.db3" }]);

        await expect(getPuzzleDatabases()).resolves.toEqual([DATABASE, DATABASE]);
    });

    it("ignores files with another extension", async () => {
        readDir.mockResolvedValue([
            { name: "notes.txt" },
            { name: "standard.duckdb" },
            { name: "extra.db3" },
        ]);

        await getPuzzleDatabases();

        expect(getPuzzleDbInfo).toHaveBeenCalledTimes(2);
    });

    it("matches the extension case insensitively", async () => {
        readDir.mockResolvedValue([{ name: "STANDARD.DUCKDB" }, { name: "Extra.Db3" }]);

        await getPuzzleDatabases();

        expect(getPuzzleDbInfo).toHaveBeenCalledTimes(2);
    });

    it("ignores entries without a name", async () => {
        readDir.mockResolvedValue([{ name: undefined }, { name: "standard.duckdb" }]);

        await getPuzzleDatabases();

        expect(getPuzzleDbInfo).toHaveBeenCalledTimes(1);
    });

    it("drops databases whose info is missing", async () => {
        readDir.mockResolvedValue([{ name: "standard.duckdb" }, { name: "extra.db3" }]);
        getPuzzleDbInfo
            .mockResolvedValueOnce({ status: "ok", data: null })
            .mockResolvedValueOnce({ status: "ok", data: DATABASE });

        await expect(getPuzzleDatabases()).resolves.toEqual([DATABASE]);
    });

    it("reports a failing lookup as a command error", async () => {
        readDir.mockResolvedValue([{ name: "broken.duckdb" }, { name: "standard.duckdb" }]);
        getPuzzleDbInfo
            .mockResolvedValueOnce({ status: "error", error: "nope" })
            .mockResolvedValueOnce({ status: "ok", data: DATABASE });

        await expect(getPuzzleDatabases()).resolves.toEqual([DATABASE]);
    });

    it("returns nothing for an empty directory", async () => {
        readDir.mockResolvedValue([]);

        await expect(getPuzzleDatabases()).resolves.toEqual([]);
        expect(getPuzzleDbInfo).not.toHaveBeenCalled();
    });
});

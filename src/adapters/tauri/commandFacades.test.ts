import { describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
    convertLegacyDatabase: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
    convertPgn: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
    exportToPgn: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
    compactDatabase: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
    mergePlayers: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
    editDbInfo: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
    deleteDuplicatedGames: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
    deleteEmptyGames: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
    getPuzzleThemes: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
    getPuzzle: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
    getThemesForPuzzle: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
    deletePuzzleDatabase: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
    isBmi2Compatible: vi.fn<() => Promise<boolean>>(),
    getGameEngineLogs: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
}));

vi.mock("@/bindings", () => ({ commands: mocks }));

import { databaseMaintenance } from "./databaseMaintenance";
import { getGameEngineLogs, isBmi2Compatible } from "./engineCompatibility";
import { puzzleCommands } from "./puzzleCommands";

describe("databaseMaintenance", () => {
    it("forwards every maintenance command with its arguments", async () => {
        mocks.convertLegacyDatabase.mockResolvedValue("legacy");
        mocks.convertPgn.mockResolvedValue("pgn");
        mocks.exportToPgn.mockResolvedValue("export");
        mocks.compactDatabase.mockResolvedValue("compact");
        mocks.mergePlayers.mockResolvedValue("merge");
        mocks.editDbInfo.mockResolvedValue("edit");
        mocks.deleteDuplicatedGames.mockResolvedValue("dupes");
        mocks.deleteEmptyGames.mockResolvedValue("empty");

        await expect(
            databaseMaintenance.convertLegacyDatabase("/db" as never, "/out"),
        ).resolves.toBe("legacy");
        await expect(
            databaseMaintenance.convertPgn("/a.pgn" as never, "/db", null, "title", null),
        ).resolves.toBe("pgn");
        await expect(databaseMaintenance.exportToPgn("/db" as never, "/a.pgn")).resolves.toBe(
            "export",
        );
        await expect(databaseMaintenance.compactDatabase("/db" as never)).resolves.toBe("compact");
        await expect(
            databaseMaintenance.mergePlayers("/db" as never, "alice", "bob"),
        ).resolves.toBe("merge");
        await expect(databaseMaintenance.editDbInfo("/db" as never, "title", "desc")).resolves.toBe(
            "edit",
        );
        await expect(databaseMaintenance.deleteDuplicatedGames("/db" as never)).resolves.toBe(
            "dupes",
        );
        await expect(databaseMaintenance.deleteEmptyGames("/db" as never)).resolves.toBe("empty");

        expect(mocks.convertLegacyDatabase).toHaveBeenCalledWith("/db", "/out");
        expect(mocks.convertPgn).toHaveBeenCalledWith("/a.pgn", "/db", null, "title", null);
        expect(mocks.exportToPgn).toHaveBeenCalledWith("/db", "/a.pgn");
        expect(mocks.compactDatabase).toHaveBeenCalledWith("/db");
        expect(mocks.mergePlayers).toHaveBeenCalledWith("/db", "alice", "bob");
        expect(mocks.editDbInfo).toHaveBeenCalledWith("/db", "title", "desc");
        expect(mocks.deleteDuplicatedGames).toHaveBeenCalledWith("/db");
        expect(mocks.deleteEmptyGames).toHaveBeenCalledWith("/db");
    });
});

describe("puzzleCommands", () => {
    it("forwards every puzzle command with its arguments", async () => {
        mocks.getPuzzleThemes.mockResolvedValue(["fork"]);
        mocks.getPuzzle.mockResolvedValue({ id: 1 });
        mocks.getThemesForPuzzle.mockResolvedValue(["pin"]);
        mocks.deletePuzzleDatabase.mockResolvedValue(undefined);

        await expect(puzzleCommands.getPuzzleThemes("/db" as never)).resolves.toEqual(["fork"]);
        await expect(puzzleCommands.getPuzzle("/db" as never, 1200, 1800, "fork")).resolves.toEqual(
            {
                id: 1,
            },
        );
        await expect(puzzleCommands.getThemesForPuzzle("/db" as never, 1)).resolves.toEqual([
            "pin",
        ]);
        await expect(puzzleCommands.deletePuzzleDatabase("/db" as never)).resolves.toBeUndefined();

        expect(mocks.getPuzzle).toHaveBeenCalledWith("/db", 1200, 1800, "fork");
        expect(mocks.getThemesForPuzzle).toHaveBeenCalledWith("/db", 1);
        expect(mocks.deletePuzzleDatabase).toHaveBeenCalledWith("/db");
    });
});

describe("engineCompatibility", () => {
    it("reports bmi2 support and reads engine logs", async () => {
        mocks.isBmi2Compatible.mockResolvedValue(true);
        mocks.getGameEngineLogs.mockResolvedValue([{ type: "gui", value: "hello" }]);

        await expect(isBmi2Compatible()).resolves.toBe(true);
        await expect(getGameEngineLogs("game-1", "white")).resolves.toEqual([
            { type: "gui", value: "hello" },
        ]);

        expect(mocks.getGameEngineLogs).toHaveBeenCalledWith("game-1", "white");
    });
});

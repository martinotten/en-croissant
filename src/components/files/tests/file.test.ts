import type { DirEntry } from "@tauri-apps/plugin-fs";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { processEntriesRecursively } from "../file";

const mocks = vi.hoisted(() => ({
    join: vi.fn<(...parts: string[]) => Promise<string>>(),
    basename: vi.fn<(path: string) => Promise<string>>(),
    exists: vi.fn<(path: string) => Promise<boolean>>(),
    readTextFile: vi.fn<(path: string) => Promise<string>>(),
    writeTextFile: vi.fn<(path: string, content: string) => Promise<void>>(),
    readDir: vi.fn<(path: string, options: unknown) => Promise<DirEntry[]>>(),
    getFileMetadata:
        vi.fn<(path: string) => Promise<{ status: "ok"; data: { last_modified: number } }>>(),
    countPgnGames: vi.fn<(path: string) => Promise<{ status: "ok"; data: number }>>(),
}));

vi.mock("@tauri-apps/api/path", () => ({
    BaseDirectory: { AppLocalData: "AppLocalData" },
    join: mocks.join,
    basename: mocks.basename,
}));
vi.mock("@tauri-apps/plugin-fs", () => ({
    BaseDirectory: { AppLocalData: "AppLocalData" },
    exists: mocks.exists,
    readDir: mocks.readDir,
    readTextFile: mocks.readTextFile,
    writeTextFile: mocks.writeTextFile,
}));
vi.mock("@/bindings", () => ({
    commands: { getFileMetadata: mocks.getFileMetadata, countPgnGames: mocks.countPgnGames },
}));

beforeEach(() => {
    mocks.join.mockImplementation((...parts: string[]) => Promise.resolve(parts.join("/")));
    mocks.basename.mockImplementation((path: string) =>
        Promise.resolve(path.split("/").pop() ?? ""),
    );
    mocks.exists.mockResolvedValue(true);
    mocks.readTextFile.mockResolvedValue(JSON.stringify({ type: "game", tags: ["opening"] }));
    mocks.writeTextFile.mockResolvedValue(undefined);
    mocks.readDir.mockResolvedValue([]);
    mocks.getFileMetadata.mockResolvedValue({ status: "ok", data: { last_modified: 1700000000 } });
    mocks.countPgnGames.mockResolvedValue({ status: "ok", data: 7 });
});

function entry(name: string, kind: "file" | "directory" | "other"): DirEntry {
    return {
        name,
        isFile: kind === "file",
        isDirectory: kind === "directory",
        isSymlink: false,
    } as DirEntry;
}

const NESTED_FILE = {
    type: "file",
    path: "/games/openings/nested.pgn",
    name: "nested",
    numGames: 7,
    metadata: { type: "game", tags: ["opening"] },
    lastModified: 1700000000,
};

describe("processEntriesRecursively", () => {
    it("reads the metadata of a .pgn file that already has a .info sidecar", async () => {
        const result = await processEntriesRecursively("/games", [entry("game.pgn", "file")]);

        expect(result).toEqual([
            {
                type: "file",
                path: "/games/game.pgn",
                name: "game",
                numGames: 7,
                metadata: { type: "game", tags: ["opening"] },
                lastModified: 1700000000,
            },
        ]);
        expect(mocks.writeTextFile).not.toHaveBeenCalled();
    });

    it("writes a default .info sidecar when the file has none", async () => {
        mocks.exists.mockResolvedValue(false);

        const result = await processEntriesRecursively("/games", [entry("game.pgn", "file")]);

        expect(mocks.writeTextFile).toHaveBeenCalledWith(
            "/games/game.info",
            JSON.stringify({ type: "other", tags: [] }),
        );
        expect(result[0]).toMatchObject({ metadata: { type: "other", tags: [] } });
    });

    it("skips entries that are not .pgn files", async () => {
        const result = await processEntriesRecursively("/games", [entry("notes.txt", "file")]);
        expect(result).toEqual([]);
    });

    it("drops entries that are neither file nor directory", async () => {
        const result = await processEntriesRecursively("/games", [entry("socket", "other")]);
        expect(result).toEqual([]);
    });

    it("wraps a directory and recurses into its children", async () => {
        mocks.readDir.mockResolvedValue([entry("nested.pgn", "file")]);

        const result = await processEntriesRecursively("/games", [entry("openings", "directory")]);

        expect(result).toEqual([
            {
                type: "directory",
                name: "openings",
                path: "/games/openings",
                children: [NESTED_FILE],
            },
        ]);
    });

    it("returns an empty directory for a directory with no children", async () => {
        const result = await processEntriesRecursively("/games", [entry("empty", "directory")]);
        expect(result).toEqual([
            { type: "directory", name: "empty", path: "/games/empty", children: [] },
        ]);
    });
});

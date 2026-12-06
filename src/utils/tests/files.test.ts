import type { tempDir } from "@tauri-apps/api/path";
import { error } from "@tauri-apps/plugin-log";
import type { commands } from "@/bindings";
import { getDefaultStore } from "jotai";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { FileMetadata } from "@/application/files/types";
import type { Tab } from "@/application/tabs/types";
import { defaultPanelTabAtom } from "@/state/atoms/preferences/app";
import { recentFilesAtom } from "@/adapters/session/recentFiles";
import { tabFamily } from "@/state/atoms/boardView";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { createFile, openFile } from "@/utils/files";

const mocks = vi.hoisted(() => ({
    tempDir: vi.fn<typeof tempDir>(),
    resolve: vi.fn<(dir: string, file: string) => Promise<string>>(),
    exists: vi.fn<(path: string) => Promise<boolean>>(),
    writeTextFile: vi.fn<(path: string, contents: string) => Promise<void>>(),
    countPgnGames: vi.fn<typeof commands.countPgnGames>(),
    readGames: vi.fn<typeof commands.readGames>(),
    lexPgn: vi.fn<typeof commands.lexPgn>(),
}));

vi.mock(import("@tauri-apps/api/path"), async (importOriginal) => ({
    ...(await importOriginal()),
    tempDir: mocks.tempDir,
    resolve: mocks.resolve,
}));

vi.mock("@tauri-apps/plugin-fs", () => ({
    exists: mocks.exists,
    writeTextFile: mocks.writeTextFile,
}));

vi.mock("@tauri-apps/plugin-log", () => ({
    error: vi.fn<(message: string) => Promise<void>>(() => Promise.resolve()),
}));

vi.mock("@/bindings", () => ({
    commands: {
        countPgnGames: mocks.countPgnGames,
        readGames: mocks.readGames,
        lexPgn: mocks.lexPgn,
    },
}));

function makeFile(overrides: Partial<FileMetadata> = {}): FileMetadata {
    return {
        type: "file",
        name: "collection.pgn",
        path: "/docs/collection.pgn",
        numGames: 5,
        metadata: { type: "game", tags: [] },
        lastModified: 1,
        ...overrides,
    };
}

const tokenFixture = [
    { type: "Header", value: { tag: "White", value: "Alice" } },
    { type: "Header", value: { tag: "Black", value: "Bob" } },
    { type: "San", value: "e4" },
    { type: "Outcome", value: "*" },
] as const;

const store = getDefaultStore();
const setTabs: React.Dispatch<React.SetStateAction<Tab[]>> = (update) => {
    store.set(tabsAtom, (previous) => (typeof update === "function" ? update(previous) : update));
};
const setActiveTab: React.Dispatch<React.SetStateAction<string | null>> = (value) => {
    store.set(activeTabAtom, (previous) => (typeof value === "function" ? value(previous) : value));
};

beforeEach(() => {
    vi.resetAllMocks();
    vi.spyOn(Math, "random").mockReturnValue(0);
    sessionStorage.clear();
    store.set(tabsAtom, []);
    store.set(activeTabAtom, null);
    store.set(recentFilesAtom, []);
    store.set(defaultPanelTabAtom, "info");
    store.set(tabFamily("00000000"), "info");
    mocks.tempDir.mockResolvedValue("/tmp");
    mocks.resolve.mockImplementation(async (dir, file) => `${dir}/${file}`);
    mocks.exists.mockResolvedValue(false);
    mocks.writeTextFile.mockResolvedValue(undefined);
    mocks.countPgnGames.mockResolvedValue({ status: "ok", data: 5 });
    mocks.readGames.mockResolvedValue({ status: "ok", data: ["from disk"] });
    mocks.lexPgn.mockResolvedValue({ status: "ok", data: [...tokenFixture] });
});

afterEach(() => {
    vi.restoreAllMocks();
    sessionStorage.clear();
});

test("raw path uses supplied PGN and game number through the real file-open use case", async () => {
    const id = await openFile("/docs/raw.pgn", setTabs, setActiveTab, {
        pgn: "supplied pgn",
        gameNumber: 3,
    });

    expect(id).toBe("00000000");
    expect(mocks.countPgnGames).toHaveBeenCalledWith("/docs/raw.pgn");
    expect(mocks.readGames).not.toHaveBeenCalled();
    expect(mocks.lexPgn).toHaveBeenCalledTimes(2);
    expect(store.get(tabsAtom)).toMatchObject([
        {
            name: "Alice - Bob",
            value: id,
            type: "analysis",
            gameOrigin: {
                kind: "file",
                gameNumber: 3,
                file: {
                    type: "file",
                    name: "/docs/raw.pgn",
                    path: "/docs/raw.pgn",
                    numGames: 5,
                    metadata: { type: "game", tags: [] },
                    lastModified: expect.any(Number),
                },
            },
        },
    ]);
    expect(JSON.parse(sessionStorage.getItem(id)!)).toMatchObject({
        version: 0,
        state: { root: { children: [expect.objectContaining({ san: "e4" })] } },
    });
    expect(store.get(activeTabAtom)).toBe(id);
});

test.each([
    [false, "file"],
    [true, "temp_file"],
] as const)(
    "metadata file preserves regular/temp origin and selects repertoire practice",
    async (inTemp, origin) => {
        const file = makeFile({
            path: inTemp ? "/tmp/repertoire.pgn" : "/docs/repertoire.pgn",
            metadata: { type: "repertoire", tags: ["opening"] },
        });
        mocks.tempDir.mockResolvedValue("/tmp");
        mocks.resolve.mockImplementation(async (dir, file) => `${dir}/${file}`);
        mocks.exists.mockResolvedValue(false);
        mocks.writeTextFile.mockResolvedValue(undefined);

        await openFile(file, setTabs, setActiveTab, { pgn: "provided repertoire", gameNumber: 4 });

        expect(mocks.readGames).not.toHaveBeenCalled();
        expect(mocks.lexPgn).toHaveBeenCalledTimes(1);
        expect(store.get(tabsAtom)[0]).toMatchObject({
            name: file.name,
            gameOrigin: { kind: origin, file, gameNumber: 4 },
        });
        expect(store.get(tabFamily("00000000"))).toBe("practice");
        expect(store.get(recentFilesAtom)).toEqual([
            {
                name: file.name,
                path: file.path,
                type: "repertoire",
                lastOpened: expect.any(Number),
            },
        ]);
    },
);

test("openFile accepts a path without any option", async () => {
    const id = await openFile("/docs/raw.pgn", setTabs, setActiveTab);

    expect(id).toBe("00000000");
    // no pgn and no game number: the use case reads the games from disk
    expect(mocks.lexPgn).toHaveBeenCalled();
    expect(mocks.readGames).toHaveBeenCalledWith("/docs/raw.pgn", 0, 0);
});

test("metadata file reads the requested game when PGN is omitted and records its recent-file metadata", async () => {
    const file = makeFile();
    await openFile(file, setTabs, setActiveTab, { gameNumber: 2 });

    expect(mocks.readGames).toHaveBeenCalledWith(file.path, 2, 2);
    expect(mocks.lexPgn).toHaveBeenCalledTimes(1);
    expect(store.get(tabsAtom)[0].gameOrigin).toEqual({ kind: "file", file, gameNumber: 2 });
    expect(store.get(recentFilesAtom)).toEqual([
        { name: file.name, path: file.path, type: "game", lastOpened: expect.any(Number) },
    ]);
    expect(store.get(tabFamily("00000000"))).toBe("info");
});

test("openFile reports a command error raised while opening", async () => {
    mocks.countPgnGames.mockResolvedValue({ status: "error", error: "cannot count" });

    await expect(
        openFile("/docs/broken.pgn", setTabs, setActiveTab, { pgn: "1. e4 *" }),
    ).rejects.toThrow("cannot count");
    // the CommandError arm reports through the logger instead of rethrowing raw
    expect(error).toHaveBeenCalledWith("cannot count");
    expect(store.get(tabsAtom)).toEqual([]);
});

test("openFile rethrows a failure that is not a command error", async () => {
    mocks.countPgnGames.mockRejectedValue(new Error("disk offline"));

    await expect(
        openFile("/docs/raw.pgn", setTabs, setActiveTab, { pgn: "1. e4 *" }),
    ).rejects.toThrow("disk offline");
    expect(error).not.toHaveBeenCalled();
    expect(store.get(tabsAtom)).toEqual([]);
});

describe("createFile", () => {
    test("only replaces the .pgn extension when writing the info file", async () => {
        mocks.resolve.mockImplementation(async (dir, file) => `${dir}/${file}`);

        await createFile({
            filename: "new",
            filetype: "repertoire",
            pgn: "1. e4 e5 *",
            dir: "/docs/archive.pgn.backup",
        });

        expect(mocks.writeTextFile).toHaveBeenNthCalledWith(
            2,
            "/docs/archive.pgn.backup/new.info",
            JSON.stringify({ type: "repertoire", tags: [] }),
        );
    });

    test("writes the pgn, its info file and reports the game count", async () => {
        mocks.countPgnGames.mockResolvedValue({ status: "ok", data: 7 });

        const result = await createFile({
            filename: "new",
            filetype: "repertoire",
            pgn: "1. e4 e5 *",
            dir: "/docs",
        });

        expect(mocks.resolve).toHaveBeenCalledWith("/docs", "new.pgn");
        expect(mocks.writeTextFile).toHaveBeenNthCalledWith(1, "/docs/new.pgn", "1. e4 e5 *");
        expect(mocks.writeTextFile).toHaveBeenNthCalledWith(
            2,
            "/docs/new.info",
            JSON.stringify({ type: "repertoire", tags: [] }),
        );
        expect(result.unwrap()).toEqual({
            type: "file",
            name: "new",
            path: "/docs/new.pgn",
            numGames: 7,
            metadata: { type: "repertoire", tags: [] },
            lastModified: expect.any(Number),
        });
    });

    test("writes a default game when no pgn is given", async () => {
        await createFile({ filename: "empty", filetype: "game", dir: "/docs" });

        const written = mocks.writeTextFile.mock.calls[0][1];
        expect(written).toContain('[Event "?"]');
        expect(written).toContain('[Result "*"]');
    });

    test("refuses to overwrite an existing file", async () => {
        mocks.exists.mockResolvedValue(true);

        const result = await createFile({ filename: "new", filetype: "game", dir: "/docs" });

        expect(mocks.exists).toHaveBeenCalledWith("/docs/new.pgn");
        expect(result.isErr).toBe(true);
        expect((result as { error: Error }).error.message).toBe("File already exists");
        expect(mocks.writeTextFile).not.toHaveBeenCalled();
    });

    test("surfaces a command error raised while counting games", async () => {
        mocks.countPgnGames.mockResolvedValue({ status: "error", error: "unreadable" });

        await expect(
            createFile({ filename: "new", filetype: "game", pgn: "1. e4 *", dir: "/docs" }),
        ).rejects.toThrow("unreadable");
        expect(error).toHaveBeenCalledWith("unreadable");
        expect(mocks.writeTextFile).toHaveBeenCalledTimes(2);
    });

    test("rethrows a counting failure that is not a command error", async () => {
        mocks.countPgnGames.mockRejectedValue(new Error("disk offline"));

        await expect(
            createFile({ filename: "new", filetype: "game", pgn: "1. e4 *", dir: "/docs" }),
        ).rejects.toThrow("disk offline");
        expect(error).not.toHaveBeenCalled();
    });
});

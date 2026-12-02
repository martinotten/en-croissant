import { resolve } from "@tauri-apps/api/path";
import { readDir } from "@tauri-apps/plugin-fs";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { commands, type PuzzleDatabaseInfo } from "@/bindings";
import { getPuzzlesDir } from "@/utils/directories";
import { mantineFeedback } from "@/adapters/feedback/mantineFeedback";
import { feedback } from "@/application/feedback/feedback";
import { error as logError } from "@tauri-apps/plugin-log";
import { getPuzzleDatabases } from "../puzzles";

vi.mock("@tauri-apps/api/path", () => ({ resolve: vi.fn<typeof resolve>() }));
vi.mock("@tauri-apps/plugin-fs", () => ({ readDir: vi.fn<typeof readDir>() }));
vi.mock("@/utils/directories", () => ({ getPuzzlesDir: vi.fn<typeof getPuzzlesDir>() }));
vi.mock("@/bindings", () => ({
    commands: { getPuzzleDbInfo: vi.fn<typeof commands.getPuzzleDbInfo>() },
}));
vi.mock("@/adapters/feedback/mantineFeedback", () => ({
    mantineFeedback: { show: vi.fn<typeof mantineFeedback.show>() },
}));
vi.mock("@/application/feedback/feedback", () => ({
    feedback: {
        genericError: vi.fn<typeof feedback.genericError>(),
    },
}));
vi.mock("@tauri-apps/plugin-log", () => ({ error: vi.fn<typeof logError>() }));

const puzzleInfo: PuzzleDatabaseInfo = {
    title: "Standard",
    description: "Standard puzzles",
    puzzleCount: 10,
    storageSize: BigInt(1024),
    path: "/puzzles/standard.duckdb",
};

type DirEntry = Awaited<ReturnType<typeof readDir>>[number];

function entry(name: string): DirEntry {
    return { name, isDirectory: false, isFile: true, isSymlink: false };
}

/** Entries always carry a name in the plugin types, so a nameless one needs a cast. */
function namelessEntry(): DirEntry {
    return { ...entry(""), name: undefined as unknown as string };
}

beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getPuzzlesDir).mockResolvedValue("/puzzles");
    vi.mocked(resolve).mockImplementation(async (...parts: string[]) => parts.join("/"));
    vi.mocked(readDir).mockResolvedValue([]);
    vi.mocked(commands.getPuzzleDbInfo).mockResolvedValue({ status: "ok", data: null });
});

describe("getPuzzleDatabases", () => {
    it("returns an empty list for a directory without puzzle databases", async () => {
        vi.mocked(readDir).mockResolvedValue([entry("games.pgn"), entry("notes.txt")]);
        await expect(getPuzzleDatabases()).resolves.toEqual([]);
        expect(commands.getPuzzleDbInfo).not.toHaveBeenCalled();
    });

    it("unwraps the info of every duckdb and db3 file", async () => {
        vi.mocked(readDir).mockResolvedValue([
            entry("standard.duckdb"),
            entry("themes.DB3"),
            entry("readme.md"),
            namelessEntry(),
        ]);
        vi.mocked(commands.getPuzzleDbInfo).mockResolvedValue({
            status: "ok",
            data: puzzleInfo,
        });

        await expect(getPuzzleDatabases()).resolves.toEqual([puzzleInfo, puzzleInfo]);
        expect(resolve).toHaveBeenCalledWith("/puzzles", "standard.duckdb");
        expect(resolve).toHaveBeenCalledWith("/puzzles", "themes.DB3");
    });

    it("skips databases that cannot be read", async () => {
        vi.mocked(readDir).mockResolvedValue([entry("good.duckdb"), entry("broken.duckdb")]);
        vi.mocked(commands.getPuzzleDbInfo).mockImplementation(async (file) =>
            file.endsWith("broken.duckdb")
                ? { status: "error", error: "cannot read database" }
                : { status: "ok", data: puzzleInfo },
        );

        await expect(getPuzzleDatabases()).resolves.toEqual([puzzleInfo]);
    });

    it("skips databases the backend reports as missing", async () => {
        vi.mocked(readDir).mockResolvedValue([entry("missing.duckdb")]);
        vi.mocked(commands.getPuzzleDbInfo).mockResolvedValue({ status: "ok", data: null });

        await expect(getPuzzleDatabases()).resolves.toEqual([]);
    });
});

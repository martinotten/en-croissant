import { appDataDir, documentDir, homeDir, resolve } from "@tauri-apps/api/path";
import { exists, mkdir } from "@tauri-apps/plugin-fs";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { getDatabasesDir, getDocumentDir, getEnginesDir, getPuzzlesDir } from "../directories";

vi.mock("@tauri-apps/api/path", () => ({
    appDataDir: vi.fn<() => Promise<string>>(),
    documentDir: vi.fn<() => Promise<string>>(),
    homeDir: vi.fn<() => Promise<string>>(),
    resolve: vi.fn<(...parts: string[]) => Promise<string>>(),
}));

vi.mock("@tauri-apps/plugin-fs", () => ({
    exists: vi.fn<(path: string) => Promise<boolean>>(),
    mkdir: vi.fn<(path: string, options?: { recursive: boolean }) => Promise<void>>(),
}));

const appData = vi.mocked(appDataDir);
const documents = vi.mocked(documentDir);
const home = vi.mocked(homeDir);
const join = vi.mocked(resolve);
const pathExists = vi.mocked(exists);
const makeDirectory = vi.mocked(mkdir);

beforeEach(() => {
    vi.clearAllMocks();
    localStorage.clear();
    appData.mockResolvedValue("/app-data");
    documents.mockResolvedValue("/documents");
    home.mockResolvedValue("/home");
    join.mockImplementation(async (...parts: string[]) => parts.join("/"));
    pathExists.mockResolvedValue(true);
});

describe("stored directory overrides", () => {
    it("uses and ensures a stored databases directory", async () => {
        localStorage.setItem("databases-dir", JSON.stringify("/custom/databases"));
        await expect(getDatabasesDir()).resolves.toBe("/custom/databases");
        expect(makeDirectory).not.toHaveBeenCalled();
    });

    it("creates a stored documents directory that is missing", async () => {
        localStorage.setItem("document-dir", JSON.stringify("/custom/documents"));
        pathExists.mockResolvedValue(false);
        await expect(getDocumentDir()).resolves.toBe("/custom/documents");
        expect(makeDirectory).toHaveBeenCalledWith("/custom/documents", { recursive: true });
    });

    it("uses and ensures stored engines and puzzles directories", async () => {
        localStorage.setItem("engines-dir", JSON.stringify("/custom/engines"));
        localStorage.setItem("puzzles-dir", JSON.stringify("/custom/puzzles"));
        await expect(getEnginesDir()).resolves.toBe("/custom/engines");
        await expect(getPuzzlesDir()).resolves.toBe("/custom/puzzles");
        expect(appData).not.toHaveBeenCalled();
    });

    it.each([
        ["invalid json", "{not json"],
        ["a non-string value", "42"],
        ["an empty string", '""'],
    ])("ignores %s and falls back to the app data directory", async (_label, stored) => {
        localStorage.setItem("databases-dir", stored);
        await expect(getDatabasesDir()).resolves.toBe("/app-data/db");
        expect(appData).toHaveBeenCalled();
    });
});

describe("default directories", () => {
    it("resolves the databases directory under the app data directory", async () => {
        pathExists.mockResolvedValue(false);
        await expect(getDatabasesDir()).resolves.toBe("/app-data/db");
        expect(join).toHaveBeenCalledWith("/app-data", "db");
        expect(makeDirectory).toHaveBeenCalledWith("/app-data/db", { recursive: true });
    });

    it("resolves the engines directory under the app data directory", async () => {
        await expect(getEnginesDir()).resolves.toBe("/app-data/engines");
        expect(join).toHaveBeenCalledWith("/app-data", "engines");
    });

    it("resolves the puzzles directory under the app data directory", async () => {
        await expect(getPuzzlesDir()).resolves.toBe("/app-data/puzzles");
        expect(join).toHaveBeenCalledWith("/app-data", "puzzles");
    });

    it("resolves the documents directory under the document directory", async () => {
        await expect(getDocumentDir()).resolves.toBe("/documents/EnCroissant");
        expect(documents).toHaveBeenCalled();
    });

    it("falls back to the home directory when documents are unavailable", async () => {
        documents.mockRejectedValue(new Error("unavailable"));
        await expect(getDocumentDir()).resolves.toBe("/home/EnCroissant");
        expect(home).toHaveBeenCalled();
    });
});

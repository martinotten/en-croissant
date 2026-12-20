import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { TreeState } from "@/domain/tree/node";
import persistedTree from "@/domain/tree/fixtures/tree-session-v0.json";
import { treeSessionStorage } from "./treeSessionStorage";
import {
    buildMigrationExport,
    exportMigrationFile,
    migrationExportFilename,
    type MigrationExportFileApi,
} from "./migrationExport";

const NOW = new Date("2026-12-19T12:34:56.000Z");
const fixture = JSON.parse(JSON.stringify(persistedTree)) as {
    version: number;
    state: TreeState;
};
const TABS = JSON.stringify([
    { name: "Game", type: "analysis", value: "tab-1", gameOrigin: { kind: "none" } },
    { name: "Hole", type: "analysis", value: "tab-2", gameOrigin: { kind: "none" } },
]);

beforeEach(() => {
    vi.useFakeTimers();
    localStorage.clear();
    sessionStorage.clear();
});

afterEach(() => {
    treeSessionStorage.removeItem("tab-1");
    treeSessionStorage.removeItem("tab-2");
    vi.runOnlyPendingTimers();
    vi.useRealTimers();
    localStorage.clear();
    sessionStorage.clear();
});

describe("buildMigrationExport", () => {
    test("includeSessionSnapshot reads pending trees without flushing them", () => {
        sessionStorage.setItem("tabs", TABS);
        sessionStorage.setItem("activeTab", '"tab-1"');
        const dirty = { ...fixture.state, dirty: true };
        treeSessionStorage.setItem("tab-1", { version: 0, state: dirty });

        expect(sessionStorage.getItem("tab-1")).toBeNull();
        const data = buildMigrationExport({ includeSessionSnapshot: true, now: NOW });

        expect(data.sessionStorage).toEqual({ activeTab: '"tab-1"', tabs: TABS });
        expect(data.trees?.["tab-1"]).toEqual({ version: 0, state: dirty });
        expect(data.missingTrees).toEqual(["tab-2"]);
        expect(sessionStorage.getItem("tab-1")).toBeNull();
    });

    test("omits the snapshot unless it is explicitly requested", () => {
        sessionStorage.setItem("tabs", TABS);
        treeSessionStorage.setItem("tab-1", { version: 0, state: fixture.state });

        const data = buildMigrationExport({ now: NOW });

        expect(data.sessionStorage).toBeUndefined();
        expect(data.trees).toBeUndefined();
        expect(data.missingTrees).toBeUndefined();
    });

    test("does not include discarded trees or credential sessions", () => {
        sessionStorage.setItem("tabs", TABS);
        localStorage.setItem(
            "sessions",
            JSON.stringify([{ lichess: { accessToken: "token-secret" } }]),
        );
        localStorage.setItem("keybinds", '{"NEW_TAB":{"keys":"mod+t"}}');
        treeSessionStorage.setItem("tab-1", { version: 0, state: fixture.state });
        treeSessionStorage.removeItem("tab-1");

        const data = buildMigrationExport({ includeSessionSnapshot: true, now: NOW });
        const serialized = JSON.stringify(data);

        expect(serialized).not.toContain("token-secret");
        expect(serialized).not.toContain("sessions");
        expect(data.localStorage.keybinds).toBe('{"NEW_TAB":{"keys":"mod+t"}}');
        expect(data.trees).toEqual({});
        expect(data.missingTrees).toEqual(["tab-1", "tab-2"]);
    });
});

describe("exportMigrationFile", () => {
    function api(
        overrides: {
            save?: MigrationExportFileApi["save"];
            writeTextFile?: MigrationExportFileApi["writeTextFile"];
        } = {},
    ) {
        const save = vi.fn<MigrationExportFileApi["save"]>(() =>
            Promise.resolve("/tmp/export.json"),
        );
        const writeTextFile = vi.fn<MigrationExportFileApi["writeTextFile"]>(() =>
            Promise.resolve(),
        );
        const files: MigrationExportFileApi = {
            save: overrides.save ?? save,
            writeTextFile: overrides.writeTextFile ?? writeTextFile,
        };
        return { save, writeTextFile, files };
    }

    test("writes captured JSON to the chosen path and summarizes it", async () => {
        localStorage.setItem("piece-set", '"staunty"');
        sessionStorage.setItem("tabs", TABS);
        treeSessionStorage.setItem("tab-1", { version: 0, state: fixture.state });
        const files = api();

        const result = await exportMigrationFile(
            { includeSessionSnapshot: true, now: NOW },
            files.files,
        );

        expect(files.save).toHaveBeenCalledWith({
            defaultPath: "en-croissant-migration-2026-12-19.json",
            filters: [{ name: "Migration export", extensions: ["json"] }],
        });
        expect(files.writeTextFile).toHaveBeenCalledTimes(1);
        const [path, contents] = files.writeTextFile.mock.calls[0];
        expect(path).toBe("/tmp/export.json");
        const parsed = JSON.parse(contents);
        expect(parsed.format).toBe("encroissant-migration");
        expect(parsed.version).toBe(1);
        expect(parsed.exportedAt).toBe("2026-12-19T12:34:56.000Z");
        expect(parsed.localStorage).toEqual({ "piece-set": '"staunty"' });
        expect(parsed.trees["tab-1"].state.dirty).toBe(false);
        expect(result).toEqual({
            status: "exported",
            path: "/tmp/export.json",
            summary: {
                localEntries: 1,
                snapshotIncluded: true,
                treeCount: 1,
                missingTreeCount: 1,
            },
        });
    });

    test("captures the snapshot before awaiting the save dialog", async () => {
        localStorage.setItem("sound-volume", "0.5");
        let resolveSave!: (value: string | null) => void;
        const files = api({
            save: vi.fn<MigrationExportFileApi["save"]>(
                () =>
                    new Promise<string | null>((resolve) => {
                        resolveSave = resolve;
                    }),
            ),
        });

        const pending = exportMigrationFile({ now: NOW }, files.files);
        localStorage.setItem("sound-volume", "0.9");
        resolveSave("/tmp/out.json");
        await pending;

        const parsed = JSON.parse(files.writeTextFile.mock.calls[0][1]);
        expect(parsed.localStorage["sound-volume"]).toBe("0.5");
    });

    test("does not write when the dialog is cancelled", async () => {
        const files = api({
            save: vi.fn<MigrationExportFileApi["save"]>(() => Promise.resolve(null)),
        });

        await expect(exportMigrationFile({ now: NOW }, files.files)).resolves.toEqual({
            status: "cancelled",
        });
        expect(files.writeTextFile).not.toHaveBeenCalled();
    });

    test("propagates write failures for the caller to display", async () => {
        const files = api({
            writeTextFile: vi.fn<MigrationExportFileApi["writeTextFile"]>(() =>
                Promise.reject(new Error("disk full")),
            ),
        });

        await expect(exportMigrationFile({ now: NOW }, files.files)).rejects.toThrow("disk full");
    });

    test("builds a dated filename", () => {
        expect(migrationExportFilename(NOW)).toBe("en-croissant-migration-2026-12-19.json");
    });
});

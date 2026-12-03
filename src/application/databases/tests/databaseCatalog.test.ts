import { describe, expect, it, vi } from "vitest";
import type { DatabaseCatalogPort } from "../ports";
import type { DatabaseInfo } from "../types";
import { isDefaultDatabaseInstalled, listDatabases } from "../databaseCatalog";

// Tauri IPC returns JSON, so `storage_size` arrives as a number even though the
// generated binding types it as `bigint` (main.rs: BigIntExportBehavior::BigInt).
const storageSize = (bytes: number) => bytes as unknown as bigint;

const database = (overrides: Partial<DatabaseInfo> = {}): DatabaseInfo =>
    ({
        type: "success",
        filename: "local.duckdb",
        file: "/db/local.duckdb",
        title: "Local",
        indexed: true,
        player_count: 2,
        event_count: 1,
        game_count: 10,
        storage_size: storageSize(1024),
        ...overrides,
    }) as DatabaseInfo;

function makePort(overrides: Partial<DatabaseCatalogPort> = {}): DatabaseCatalogPort {
    return {
        listFiles: vi.fn<DatabaseCatalogPort["listFiles"]>(async () => []),
        resolvePath: vi.fn<DatabaseCatalogPort["resolvePath"]>(async (...parts) => parts.join("/")),
        getDatabaseInfo: vi.fn<DatabaseCatalogPort["getDatabaseInfo"]>(async (path) =>
            database({ file: path }),
        ),
        ...overrides,
    };
}

describe("listDatabases", () => {
    it("keeps only duckdb/db3 files and skips entries without a name", async () => {
        const port = makePort({
            listFiles: vi.fn(async () => [
                { name: "a.duckdb", isDirectory: false, isFile: true, isSymlink: false },
                { name: "b.DB3", isDirectory: false, isFile: true, isSymlink: false },
                { name: "notes.txt", isDirectory: false, isFile: true, isSymlink: false },
                { name: undefined, isDirectory: false, isFile: true, isSymlink: false },
            ]) as never,
        });

        const databases = await listDatabases(port, "/db");

        expect(port.resolvePath).toHaveBeenCalledTimes(2);
        expect(databases.map((entry) => entry.file)).toEqual(["/db/a.duckdb", "/db/b.DB3"]);
    });

    it("drops databases whose info lookup rejects", async () => {
        const port = makePort({
            listFiles: vi.fn(async () => [
                { name: "ok.duckdb", isDirectory: false, isFile: true, isSymlink: false },
                { name: "broken.duckdb", isDirectory: false, isFile: true, isSymlink: false },
            ]) as never,
            getDatabaseInfo: vi.fn(async (path: string) => {
                if (path.endsWith("broken.duckdb")) throw new Error("cannot open");
                return database({ file: path });
            }),
        });

        const databases = await listDatabases(port, "/db");

        expect(databases.map((entry) => entry.file)).toEqual(["/db/ok.duckdb"]);
    });
});

describe("isDefaultDatabaseInstalled", () => {
    it("matches a database by title", () => {
        expect(
            isDefaultDatabaseInstalled([database({ title: "Lichess Elite" })], "Lichess Elite"),
        ).toBe(true);
    });

    it("matches a database by its filename", () => {
        expect(
            isDefaultDatabaseInstalled(
                [database({ title: "Renamed", filename: "Elite.duckdb" })],
                "Elite",
            ),
        ).toBe(true);
    });

    it("ignores legacy databases and look-alike names", () => {
        expect(
            isDefaultDatabaseInstalled(
                [
                    database({ type: "legacy", title: "Elite", filename: "Elite.duckdb" }),
                    database({ title: "Elite2", filename: "Elite2.duckdb" }),
                    database({ title: "Elite.db3", filename: "Elite.db3" }),
                    database({ title: "Elite ", filename: "Elite .duckdb" }),
                ],
                "Elite",
            ),
        ).toBe(false);
    });
});

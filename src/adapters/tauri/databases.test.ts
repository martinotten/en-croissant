import { describe, expect, it, vi } from "vitest";
import { CommandError } from "@/application/errors";
import { listDatabases } from "@/application/databases/databaseCatalog";
import {
    queryGames,
    queryPlayers,
    queryTournaments,
    searchPosition,
} from "@/application/databases/databaseQueries";
import type { DatabaseCatalogPort, DatabaseSearchPort } from "@/application/databases/ports";
import type { DatabaseInfo } from "@/application/databases/types";
import { createTauriDatabaseAdapter, type DatabaseTauriApi } from "./databases";

const emptyResponse = { data: [], count: 0 };
// Tauri IPC returns JSON, so `storage_size` arrives as a number even though the
// generated binding types it as `bigint` (main.rs: BigIntExportBehavior::BigInt).
const storageSize = (bytes: number) => bytes as unknown as bigint;

function makeApi(overrides: Partial<DatabaseTauriApi> = {}): DatabaseTauriApi {
    return {
        readDir: vi.fn<DatabaseTauriApi["readDir"]>(async () => []),
        resolve: vi.fn<DatabaseTauriApi["resolve"]>(async (...parts) => parts.join("/")),
        getDbInfo: vi.fn<DatabaseTauriApi["getDbInfo"]>(async () => ({
            status: "ok" as const,
            data: {
                needs_conversion: false,
                title: "Local",
                description: "",
                player_count: 2,
                event_count: 1,
                game_count: 10,
                storage_size: storageSize(100),
                filename: "local.duckdb",
            },
        })),
        getGames: vi.fn<DatabaseTauriApi["getGames"]>(async () => ({
            status: "ok",
            data: emptyResponse,
        })),
        getPlayers: vi.fn<DatabaseTauriApi["getPlayers"]>(async () => ({
            status: "ok",
            data: emptyResponse,
        })),
        getTournaments: vi.fn<DatabaseTauriApi["getTournaments"]>(async () => ({
            status: "ok",
            data: emptyResponse,
        })),
        searchPosition: vi.fn<DatabaseTauriApi["searchPosition"]>(async () => ({
            status: "ok",
            data: [[], []] as [never[], never[]],
        })),
        ...overrides,
    };
}

function databaseInfo(path: string): DatabaseInfo {
    return {
        type: "success",
        file: path,
        needs_conversion: false,
        title: path,
        description: "",
        player_count: 0,
        event_count: 0,
        game_count: 0,
        storage_size: storageSize(0),
        filename: path.split("/").at(-1) ?? path,
    };
}

describe("Tauri database adapter", () => {
    it("maps legacy and command-error database info without conflating conversion with deletion", async () => {
        const api = makeApi({
            getDbInfo: vi.fn<DatabaseTauriApi["getDbInfo"]>(async () => ({
                status: "ok",
                data: {
                    needs_conversion: true,
                    title: "Old",
                    description: "",
                    player_count: 0,
                    event_count: 0,
                    game_count: 1,
                    storage_size: storageSize(7),
                    filename: "old.db3",
                },
            })),
        });
        const adapter = createTauriDatabaseAdapter(api);

        expect(await adapter.getDatabaseInfo("/db/old.db3")).toMatchObject({
            type: "legacy",
            file: "/db/old.db3",
            filename: "old.db3",
        });

        api.getDbInfo = vi.fn<DatabaseTauriApi["getDbInfo"]>(async () => ({
            status: "error",
            error: "raw info error",
        }));
        expect(await adapter.getDatabaseInfo("/db/bad.db3")).toEqual({
            type: "error",
            file: "/db/bad.db3",
            filename: "/db/bad.db3",
            error: "raw info error",
            indexed: false,
        });
    });

    it("maps backend query failures into typed errors", async () => {
        const adapter = createTauriDatabaseAdapter(
            makeApi({
                getGames: vi.fn<DatabaseTauriApi["getGames"]>(async () => ({
                    status: "error",
                    error: "query failed",
                })),
            }),
        );

        const result = await adapter.queryGames("/db.sqlite", {});

        expect(result).toHaveProperty("status", "error");
        expect(result).toHaveProperty("error", expect.any(CommandError));
        expect(result).toHaveProperty("error.rawMessage", "query failed");
    });

    it("translates normalized application queries to the generated database DTOs", async () => {
        const api = makeApi();
        const adapter = createTauriDatabaseAdapter(api);

        await queryGames(adapter, "/db.sqlite", {
            player1: "Alice",
            range1: [1, 2000],
            options: { skipCount: true, page: 2, pageSize: 50, sort: "date", direction: "asc" },
        });
        await queryPlayers(adapter, "/db.sqlite", {
            name: "Bob",
            range: [1000, 4000],
            options: { skipCount: false, page: 3, pageSize: 20, sort: "elo", direction: "asc" },
        });
        await queryTournaments(adapter, "/db.sqlite", { name: "Event" });
        await searchPosition(
            adapter,
            "/db.sqlite",
            { position: { fen: "fen", type_: "other" } },
            "tab-1",
        );

        expect(api.getGames).toHaveBeenCalledWith("/db.sqlite", {
            player1: "Alice",
            range1: [1, 2000],
            player2: undefined,
            range2: undefined,
            tournament: undefined,
            sides: undefined,
            outcome: undefined,
            start_date: undefined,
            end_date: undefined,
            position: null,
            options: {
                skipCount: true,
                page: 2,
                pageSize: 50,
                sort: "date",
                direction: "asc",
            },
        });
        expect(api.getPlayers).toHaveBeenCalledWith("/db.sqlite", {
            options: { skipCount: false, page: 3, pageSize: 20, sort: "elo", direction: "asc" },
            name: "Bob",
            range: undefined,
        });
        expect(api.getTournaments).toHaveBeenCalledWith("/db.sqlite", {
            options: {
                skipCount: false,
                page: undefined,
                pageSize: undefined,
                sort: "games_count",
                direction: "desc",
            },
            name: "Event",
        });
        expect(api.searchPosition).toHaveBeenCalledWith(
            "/db.sqlite",
            expect.objectContaining({ position: { fen: "fen", type_: "exact" } }),
            "tab-1",
        );
    });

    it("returns typed errors for stopped and failed position searches", async () => {
        const api = makeApi({
            searchPosition: vi.fn<DatabaseTauriApi["searchPosition"]>(async () => ({
                status: "error",
                error: "Search stopped",
            })),
        });
        const adapter = createTauriDatabaseAdapter(api);

        const stopped = await adapter.searchPosition("/db.sqlite", {}, "tab-1");
        expect(stopped).toHaveProperty("status", "error");
        expect(stopped).toHaveProperty("error", expect.any(CommandError));
        expect(stopped).toHaveProperty("error.rawMessage", "Search stopped");
        api.searchPosition = vi.fn<DatabaseTauriApi["searchPosition"]>(async () => ({
            status: "error",
            error: "position failed",
        }));
        const result = await adapter.searchPosition("/db.sqlite", {}, "tab-1");
        expect(result).toHaveProperty("status", "error");
        expect(result).toHaveProperty("error.rawMessage", "position failed");
    });

    it("lists database extensions in directory order and ignores individual reads that reject", async () => {
        const port: DatabaseSearchPort & DatabaseCatalogPort = {
            queryGames: vi.fn<DatabaseSearchPort["queryGames"]>(),
            queryPlayers: vi.fn<DatabaseSearchPort["queryPlayers"]>(),
            queryTournaments: vi.fn<DatabaseSearchPort["queryTournaments"]>(),
            searchPosition: vi.fn<DatabaseSearchPort["searchPosition"]>(),
            listFiles: vi.fn<DatabaseCatalogPort["listFiles"]>(async () => [
                { name: "first.duckdb" },
                { name: "skip.txt" },
                { name: "second.DB3" },
                { name: "reject.db3" },
            ]),
            resolvePath: vi.fn<DatabaseCatalogPort["resolvePath"]>(
                async (directory, name) => `${directory}/${name}`,
            ),
            getDatabaseInfo: vi.fn<DatabaseCatalogPort["getDatabaseInfo"]>(async (path) => {
                if (path.endsWith("reject.db3")) throw new Error("unreadable");
                return databaseInfo(path);
            }),
        };

        const databases = await listDatabases(port, "/db");

        expect(port.resolvePath).toHaveBeenCalledTimes(3);
        expect(databases.map((database) => database.file)).toEqual([
            "/db/first.duckdb",
            "/db/second.DB3",
        ]);
    });
});

describe("query defaults", () => {
    it("fills in the defaults for partial and missing query options", async () => {
        const api = makeApi();
        const adapter = createTauriDatabaseAdapter(api);

        await queryGames(adapter, "/db.sqlite", {
            options: { page: 1, pageSize: 10 },
        } as never);
        await queryPlayers(adapter, "/db.sqlite", { options: {} } as never);
        await queryTournaments(adapter, "/db.sqlite", {} as never);

        expect(api.getGames).toHaveBeenCalledWith("/db.sqlite", {
            player1: undefined,
            range1: undefined,
            player2: undefined,
            range2: undefined,
            tournament: undefined,
            sides: undefined,
            outcome: undefined,
            start_date: undefined,
            end_date: undefined,
            position: null,
            options: {
                skipCount: false,
                page: 1,
                pageSize: 10,
                sort: "id",
                direction: "desc",
            },
        });
        expect(api.getPlayers).toHaveBeenCalledWith("/db.sqlite", {
            options: {
                skipCount: false,
                page: undefined,
                pageSize: undefined,
                sort: undefined,
                direction: undefined,
            },
            name: undefined,
            range: undefined,
        });
        expect(api.getTournaments).toHaveBeenCalledWith("/db.sqlite", {
            options: {
                skipCount: false,
                page: undefined,
                pageSize: undefined,
                sort: "games_count",
                direction: "desc",
            },
            name: null,
        });
    });

    it("keeps the option block empty when the port is queried without options", async () => {
        const api = makeApi();
        const adapter = createTauriDatabaseAdapter(api);

        await adapter.queryGames("/db.sqlite", {} as never);

        expect(api.getGames).toHaveBeenCalledWith(
            "/db.sqlite",
            expect.objectContaining({ options: null }),
        );
    });

    it("applies its own defaults when the port is called directly", async () => {
        const api = makeApi();
        const adapter = createTauriDatabaseAdapter(api);

        await adapter.queryGames("/db.sqlite", { options: { page: 1, pageSize: 10 } } as never);
        await adapter.queryTournaments("/db.sqlite", { name: "Event" } as never);
        await adapter.queryTournaments("/db.sqlite", {
            name: "Event",
            options: { skipCount: true, page: 4, pageSize: 7, sort: "name", direction: "asc" },
        } as never);

        expect(api.getGames).toHaveBeenCalledWith(
            "/db.sqlite",
            expect.objectContaining({
                position: undefined,
                options: { skipCount: false, page: 1, pageSize: 10, sort: "id", direction: "desc" },
            }),
        );
        expect(api.getTournaments).toHaveBeenNthCalledWith(1, "/db.sqlite", {
            options: {
                skipCount: false,
                page: undefined,
                pageSize: undefined,
                sort: "games_count",
                direction: "desc",
            },
            name: "Event",
        });
        expect(api.getTournaments).toHaveBeenNthCalledWith(2, "/db.sqlite", {
            options: { skipCount: true, page: 4, pageSize: 7, sort: "name", direction: "asc" },
            name: "Event",
        });
    });

    it("forwards a true skipCount for players", async () => {
        const api = makeApi();
        const adapter = createTauriDatabaseAdapter(api);

        await queryPlayers(adapter, "/db.sqlite", {
            name: "Bob",
            options: { skipCount: true, page: 1, pageSize: 10 },
        } as never);

        expect(api.getPlayers).toHaveBeenCalledWith("/db.sqlite", {
            options: {
                skipCount: true,
                page: 1,
                pageSize: 10,
                sort: undefined,
                direction: undefined,
            },
            name: "Bob",
            range: undefined,
        });
    });

    it("sends an empty fen when the position search has none", async () => {
        const api = makeApi();
        const adapter = createTauriDatabaseAdapter(api);

        await adapter.searchPosition("/db.sqlite", {}, "tab-1");

        expect(api.searchPosition).toHaveBeenCalledWith(
            "/db.sqlite",
            { position: { fen: "", type_: "exact" } },
            "tab-1",
        );
    });

    it("passes successful results through unchanged", async () => {
        const adapter = createTauriDatabaseAdapter(makeApi());

        await expect(adapter.queryGames("/db.sqlite", {} as never)).resolves.toEqual({
            status: "ok",
            data: emptyResponse,
        });
        await expect(adapter.queryPlayers("/db.sqlite", { options: {} } as never)).resolves.toEqual(
            { status: "ok", data: emptyResponse },
        );
        await expect(adapter.queryTournaments("/db.sqlite", {} as never)).resolves.toEqual({
            status: "ok",
            data: emptyResponse,
        });
        await expect(adapter.searchPosition("/db.sqlite", {}, "tab-1")).resolves.toEqual({
            status: "ok",
            data: [[], []],
        });
    });

    it("delegates the directory listing and the path resolution", async () => {
        const api = makeApi();
        const adapter = createTauriDatabaseAdapter(api);

        await expect(adapter.listFiles("/db")).resolves.toEqual([]);
        await expect(adapter.resolvePath("/db", "local.duckdb")).resolves.toBe("/db/local.duckdb");

        expect(api.readDir).toHaveBeenCalledWith("/db");
        expect(api.resolve).toHaveBeenCalledWith("/db", "local.duckdb");
    });
});

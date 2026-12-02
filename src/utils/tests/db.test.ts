import { beforeEach, describe, expect, it, vi } from "vitest";
import { CommandError } from "@/application/errors";
import type { DatabaseResult } from "@/application/databases/types";

const mocks = vi.hoisted(() => ({
    adapter: { kind: "tauri-database-adapter" },
    listDatabases: vi.fn<(adapter: unknown, dir: string) => Promise<unknown[]>>(),
    isDefaultDatabaseInstalled: vi.fn<(adapter: unknown, dir: string) => Promise<boolean>>(),
    getDatabasesDir: vi.fn<() => Promise<string>>(),
    queryGames:
        vi.fn<
            (adapter: unknown, db: string, query: unknown) => Promise<DatabaseResult<unknown[]>>
        >(),
    queryPlayers:
        vi.fn<
            (adapter: unknown, db: string, query: unknown) => Promise<DatabaseResult<unknown[]>>
        >(),
    queryTournaments:
        vi.fn<
            (adapter: unknown, db: string, query: unknown) => Promise<DatabaseResult<unknown[]>>
        >(),
    searchPosition:
        vi.fn<
            (
                adapter: unknown,
                db: string,
                query: unknown,
                tab: string,
            ) => Promise<DatabaseResult<unknown>>
        >(),
    normalizeGameQuery: vi.fn<(query: unknown) => unknown>((query) => query),
    fetch: vi.fn<(url: string, init: unknown) => Promise<Response>>(),
    show: vi.fn<() => void>(),
}));

vi.mock("@/adapters/tauri/databases", () => ({
    createTauriDatabaseAdapter: () => mocks.adapter,
}));

vi.mock("@/application/databases/databaseCatalog", () => ({
    listDatabases: mocks.listDatabases,
    isDefaultDatabaseInstalled: mocks.isDefaultDatabaseInstalled,
}));

vi.mock("@/application/databases/databaseQueries", () => ({
    queryGames: mocks.queryGames,
    queryPlayers: mocks.queryPlayers,
    queryTournaments: mocks.queryTournaments,
    searchPosition: mocks.searchPosition,
    normalizeGameQuery: mocks.normalizeGameQuery,
}));

vi.mock("@/utils/directories", () => ({ getDatabasesDir: mocks.getDatabasesDir }));

vi.mock("@tauri-apps/plugin-http", () => ({ fetch: mocks.fetch }));

vi.mock("@/adapters/feedback/mantineFeedback", () => ({
    mantineFeedback: { show: mocks.show, fail: vi.fn<() => void>() },
}));

vi.mock("@tauri-apps/plugin-log", () => ({
    error: vi.fn<(message: string) => Promise<void>>(() => Promise.resolve()),
}));

import {
    getDatabases,
    getDefaultPuzzleDatabases,
    getTournamentGames,
    isDefaultDatabaseInstalled,
    normalizeGameQuery,
    query_games,
    query_players,
    query_tournaments,
    searchPosition,
} from "../db";

beforeEach(() => {
    vi.clearAllMocks();
    mocks.getDatabasesDir.mockResolvedValue("/databases");
});

describe("database query wrappers", () => {
    it("returns the data of a successful query", async () => {
        mocks.queryGames.mockResolvedValue({ status: "ok", data: [{ id: 1 }] });

        await expect(query_games("/db", { options: {} })).resolves.toEqual([{ id: 1 }]);
        expect(mocks.queryGames).toHaveBeenCalledWith(mocks.adapter, "/db", { options: {} });
    });

    it("reports and throws the raw message of a failed query", async () => {
        mocks.queryGames.mockResolvedValue({
            status: "error",
            error: new CommandError("database is locked"),
        });

        await expect(query_games("/db", {})).rejects.toThrow("database is locked");
        expect(mocks.show).toHaveBeenCalled();
    });

    it("unwraps player and tournament queries", async () => {
        mocks.queryPlayers.mockResolvedValue({ status: "ok", data: ["player"] });
        mocks.queryTournaments.mockResolvedValue({ status: "ok", data: ["tournament"] });

        await expect(
            query_players("/db", { options: { sort: "name", direction: "asc" } }),
        ).resolves.toEqual(["player"]);
        await expect(query_tournaments("/db", {})).resolves.toEqual(["tournament"]);
    });

    it("loads tournament games in ascending id order", async () => {
        mocks.queryGames.mockResolvedValue({ status: "ok", data: [] });

        await getTournamentGames("/db", "Wijk aan Zee");

        expect(mocks.queryGames).toHaveBeenCalledWith(mocks.adapter, "/db", {
            options: { direction: "asc", sort: "id", skipCount: true },
            tournament: "Wijk aan Zee",
        });
    });

    it("lists the databases in the databases directory", async () => {
        mocks.listDatabases.mockResolvedValue([{ filename: "games" }]);

        await expect(getDatabases()).resolves.toEqual([{ filename: "games" }]);
        expect(mocks.listDatabases).toHaveBeenCalledWith(mocks.adapter, "/databases");
    });

    it("re-exports the catalog helpers", async () => {
        mocks.isDefaultDatabaseInstalled.mockResolvedValue(true);
        await expect(isDefaultDatabaseInstalled(mocks.adapter as never, "/d")).resolves.toBe(true);
        expect(normalizeGameQuery({})).toEqual({});
    });
});

describe("searchPosition", () => {
    it("drops the path from the query options", async () => {
        mocks.searchPosition.mockResolvedValue({
            status: "ok",
            data: [[{ move: "e4" }], [{ id: 1 }]],
        });

        await expect(
            searchPosition({ path: "/db", position: { fen: "fen", type_: "exact" } }, "tab-1"),
        ).resolves.toEqual([[{ move: "e4" }], [{ id: 1 }]]);

        expect(mocks.searchPosition).toHaveBeenCalledWith(
            mocks.adapter,
            "/db",
            { position: { fen: "fen", type_: "exact" } },
            "tab-1",
        );
    });

    it("rejects quietly when the search was stopped", async () => {
        mocks.searchPosition.mockResolvedValue({
            status: "error",
            error: new CommandError("Search stopped"),
        });

        await expect(searchPosition({ path: "/db" }, "tab-1")).rejects.toBeUndefined();
        expect(mocks.show).not.toHaveBeenCalled();
    });

    it("reports a real failure", async () => {
        mocks.searchPosition.mockResolvedValue({
            status: "error",
            error: new CommandError("no such table"),
        });

        await expect(searchPosition({ path: "/db" }, "tab-1")).rejects.toThrow("no such table");
        expect(mocks.show).toHaveBeenCalled();
    });
});

describe("getDefaultPuzzleDatabases", () => {
    it("downloads the puzzle database list from encroissant.org", async () => {
        const payload = [{ title: "Puzzles", downloadLink: "https://example.org/p.zip" }];
        mocks.fetch.mockResolvedValue({
            ok: true,
            json: async () => payload,
        } as Response);

        await expect(getDefaultPuzzleDatabases()).resolves.toEqual(payload);
        expect(mocks.fetch).toHaveBeenCalledWith("https://www.encroissant.org/puzzle_databases", {
            method: "GET",
        });
    });

    it("throws when the download fails", async () => {
        mocks.fetch.mockResolvedValue({ ok: false } as Response);

        await expect(getDefaultPuzzleDatabases()).rejects.toThrow(
            "Failed to fetch puzzle databases",
        );
    });
});

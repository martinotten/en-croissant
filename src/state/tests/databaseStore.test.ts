import React, { act } from "react";
import { createRoot } from "react-dom/client";
import { beforeEach, describe, expect, it } from "vitest";
import type { SuccessDatabaseInfo } from "@/utils/db";
import { activeDatabaseViewStore, useActiveDatabaseViewStore } from "../store/database";

// Tauri IPC hands the webview JSON, so `storage_size` reaches the app as a plain
// number even though the generated binding types it as `bigint` (main.rs exports
// bindings with `BigIntExportBehavior::BigInt`). Fixtures must match the runtime
// value: a real `BigInt` would make `JSON.stringify` throw in sessionStorage and
// test a state the app can never be in.
const storageSize = (bytes: number) => bytes as unknown as bigint;

const database: SuccessDatabaseInfo = {
    type: "success",
    file: "/databases/games.duckdb",
    needs_conversion: false,
    filename: "games.duckdb",
    title: "Games",
    description: "",
    player_count: 2,
    event_count: 1,
    game_count: 10,
    storage_size: storageSize(1024),
};

function state() {
    return activeDatabaseViewStore.getState();
}

beforeEach(() => {
    sessionStorage.clear();
    activeDatabaseViewStore.setState(activeDatabaseViewStore.getInitialState(), true);
});

describe("database view store", () => {
    it("stores the active database and resets the panels", () => {
        state().setGamesSelectedGame(3);
        state().setActiveTab("players");

        state().setDatabase(database);
        state().setGamesSelectedGame(7);
        state().setDatabase(database);

        expect(state().database).toEqual(database);
        expect(state().games.selectedGame).toBeUndefined();
        expect(state().activeTab).toBe("players");
    });

    it("persists the active database so a reload can restore it", () => {
        state().setDatabase(database);

        const persisted = JSON.parse(sessionStorage.getItem("database-view") ?? "null");

        expect(persisted.state.database).toEqual(database);
    });

    it("clears the database and returns to the games tab", () => {
        state().setDatabase(database);
        state().setActiveTab("tournaments");

        state().clearDatabase();

        expect(state().database).toBeUndefined();
        expect(state().activeTab).toBe("games");
        expect(state().tournaments.query.name).toBe("");
    });

    it("tracks the games panel", () => {
        expect(state().games.isFilterExpanded).toBe(false);

        state().toggleGamesOpenedSettings();
        expect(state().games.isFilterExpanded).toBe(true);

        state().setGamesSelectedGame(12);
        expect(state().games.selectedGame).toBe(12);

        state().setGamesQuery({ player1: "alice" } as never);
        expect(state().games.query).toEqual({ player1: "alice" });
    });

    it("tracks the players panel", () => {
        state().setPlayersSelectedPlayer("alice");
        state().setPlayersActiveTab("ratings");
        state().setPlayersQuery({ name: "alice" } as never);

        expect(state().players.selectedPlayer).toBe("alice");
        expect(state().players.activeTab).toBe("ratings");
        expect(state().players.query).toEqual({ name: "alice" });
    });

    it("tracks the tournaments panel", () => {
        state().setTournamentsSelectedTournament("Wijk aan Zee");
        state().setTournamentsActiveTab("leaderboard");
        state().setTournamentsQuery({ name: "Wijk" } as never);

        expect(state().tournaments.selectedTournament).toBe("Wijk aan Zee");
        expect(state().tournaments.activeTab).toBe("leaderboard");
        expect(state().tournaments.query).toEqual({ name: "Wijk" });
    });

    it("switches the active tab", () => {
        state().setActiveTab("tournaments");
        expect(state().activeTab).toBe("tournaments");
    });

    it("starts every panel with its default query", () => {
        expect(state().activeTab).toBe("games");
        expect(state().games).toEqual({
            isFilterExpanded: false,
            selectedGame: undefined,
            query: {
                player1: undefined,
                range1: [0, 3000],
                player2: undefined,
                range2: [0, 3000],
                sides: "WhiteBlack",
                outcome: undefined,
                position: undefined,
                options: {
                    sort: "date",
                    direction: "desc",
                    pageSize: 25,
                    page: 1,
                    skipCount: false,
                },
            },
        });
        expect(state().players).toEqual({
            activeTab: "overview",
            query: {
                name: undefined,
                range: undefined,
                options: {
                    page: 1,
                    pageSize: 25,
                    sort: "name",
                    direction: "desc",
                    skipCount: false,
                },
            },
        });
        expect(state().tournaments).toEqual({
            activeTab: "games",
            query: {
                name: "",
                options: {
                    page: 1,
                    pageSize: 25,
                    sort: "name",
                    direction: "desc",
                    skipCount: false,
                },
            },
        });
    });

    it("exposes a hook that reads the store", async () => {
        state().setActiveTab("players");
        const container = document.createElement("div");
        const root = createRoot(container);
        const seen: string[] = [];

        function Harness() {
            seen.push(useActiveDatabaseViewStore((s) => s.activeTab));
            return null;
        }

        await act(async () => {
            root.render(React.createElement(Harness));
        });

        expect(seen.at(-1)).toBe("players");
        await act(async () => root.unmount());
    });
});

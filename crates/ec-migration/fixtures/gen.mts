// @ts-nocheck
// Regenerates the migration snapshot fixtures from the REAL exporter
// (`src/application/migration/exportMigration.ts`), using the same in-memory
// storage shape as its unit tests.
//
// Run from the repository root:
//   /tmp/opencode/tsx/node_modules/.bin/tsx crates/ec-migration/fixtures/gen.mts

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
    createMigrationExport,
    MIGRATION_EXPORT_FORMAT,
    MIGRATION_EXPORT_VERSION,
} from "../../../src/application/migration/exportMigration.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const NOW = new Date("2026-12-19T12:34:56.000Z");

function makeStorage(map) {
    return {
        get length() {
            return map.size;
        },
        key: (index) => {
            const keys = [...map.keys()];
            return index >= 0 && index < keys.length ? keys[index] : null;
        },
        getItem: (key) => map.get(key) ?? null,
    };
}

function source({ local = {}, session = {}, trees = {} } = {}) {
    const localMap = new Map(Object.entries(local));
    const sessionMap = new Map(Object.entries(session));
    const treeMap = new Map(Object.entries(trees));
    return {
        localStorage: makeStorage(localMap),
        sessionStorage: makeStorage(sessionMap),
        trees: { getItem: (key) => treeMap.get(key) ?? null },
    };
}

function write(name, data) {
    writeFileSync(join(HERE, name), `${JSON.stringify(data, null, 2)}\n`);
}

const json = (value) => JSON.stringify(value);

const practiceDeck = {
    positions: [
        {
            fen: "rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2",
            answer: "Nf3",
            card: {
                due: "2026-01-15T12:00:00.000Z",
                stability: 0,
                difficulty: 0,
                elapsed_days: 0,
                scheduled_days: 0,
                reps: 0,
                lapses: 0,
                state: 0,
            },
        },
    ],
    logs: [],
};
const emptyDeck = { positions: [], logs: [] };

const fullLocal = {
    "mantine-color-scheme": "dark",
    "mantine-primary-color": json("violet"),
    "native-bar": "true",
    "show-sidebar": "false",
    "show-tabbar": "true",
    "telemetry-enabled": "false",
    "auto-save": "true",
    "default-panel-tab": json("analysis"),
    "move-method": json("drag"),
    "piece-animation": json("fast"),
    "move-input": "true",
    "show-dests": "false",
    "move-highlight": "false",
    "snap-dests": "true",
    "show-arrows": "true",
    "show-consecutive-arrows": "true",
    "show-variation-arrows": "false",
    "erase-drawables-on-click": "true",
    "auto-promote": "false",
    "board-scroll": "true",
    "material-display": json("all"),
    "forced-ep": "true",
    "show-coordinates-v2": json("edge"),
    "piece-set": json("cburnett"),
    "board-image": json("wood.jpg"),
    "is-3d": "false",
    "preview-board-on-hover": "true",
    "flip-board-after-move": "true",
    "table-view": "true",
    "font-size": "110",
    "letters": json("letters"),
    "move-notation": json("letters"),
    "spell-check": "true",
    "sound-collection": json("standard"),
    "sound-volume": "0.5",
    "game-input-color": json("black"),
    "game-player1-settings": json({
        type: "human",
        name: "Alice",
        timeControl: { milliseconds: 180000, increment: 2000 },
        timeUnit: "m",
        incrementUnit: "s",
    }),
    "game-player2-settings": json({
        type: "engine",
        engine: null,
        go: { t: "Time", c: 500 },
        engineSettings: [],
    }),
    "game-same-time-control": "false",
    "game-opening-book-path": json("/books/book.bin"),
    "game-opening-book-enabled": "true",
    "game-opening-book-max-ply": "30",
    "coverage-min-games": "25",
    "practice-auto-difficulty": json("3"),
    "puzzle-db": json("/puzzles/standard.duckdb"),
    "hide-puzzle-rating": "true",
    "progressive-puzzles": "true",
    "puzzle-jump-immediately": "false",
    "track-puzzle-time": "false",
    "puzzle-ratings": json([1200, 1800]),
    "puzzle-theme": json("fork"),
    "reference-database": json("/databases/ref.duckdb"),
    "lichess-all-options": json({
        ratings: [1600, 1800],
        speeds: ["blitz"],
        since: new Date("2020-01-01T00:00:00.000Z"),
        color: "white",
    }),
    "lichess-master-options": json({
        since: new Date("2019-01-01T00:00:00.000Z"),
        moves: 12,
    }),
    "detached-engine": json("/engines/stockfish"),
    "report-settings": json({
        novelty: true,
        reversed: false,
        variations: true,
        goMode: { t: "Time", c: 500 },
        engine: "",
    }),
    windowsState: json({ currentNode: "left" }),
    compactWindowsState: json({ currentNode: null }),
    keybinds: json({
        NEW_TAB: { name: "New tab", keys: "mod+t" },
        CLOSE_TAB: { name: "Close tab", keys: "mod+w" },
        OPEN_FILE: { name: "Open File", keys: "mod+o" },
        SAVE_FILE: { name: "Save File", keys: "mod+s" },
        COPY_PGN: { name: "Copy PGN", keys: "mod+k" },
        SWAP_ORIENTATION: { name: "Swap orientation", keys: "f" },
        NEXT_MOVE: { name: "Next move", keys: "arrowright" },
        PREVIOUS_MOVE: { name: "Previous move", keys: "arrowleft" },
        GO_TO_START: { name: "Go to start of game", keys: "shift+arrowup" },
        GO_TO_END: { name: "Go to end of game", keys: "shift+down" },
        DELETE_MOVE: { name: "Delete move", keys: "delete" },
        CYCLE_TABS: { name: "Cycle tabs", keys: "ctrl+tab" },
        REVERSE_CYCLE_TABS: { name: "Reverse cycle tabs", keys: "ctrl+shift+tab" },
        GENERATE_REPORT: { name: "Generate game report", keys: "f12" },
    }),
    "recent-files": json([
        {
            name: "game",
            path: "/nonexistent/recent/game.pgn",
            type: "game",
            lastOpened: 1766147696000,
        },
    ]),
    "document-dir": json("/nonexistent/documents"),
    "databases-dir": json("/nonexistent/databases"),
    "engines-dir": json("/nonexistent/engines"),
    "puzzles-dir": json("/nonexistent/puzzles"),
    i18nextLng: "de-DE",
    "deck-/games/repertoire.pgn-0": json(practiceDeck),
    "deck-/games/my-repertoire.pgn-3": json(emptyDeck),
    "deck--0": json(emptyDeck),
};

write(
    "snapshot-v1-full.json",
    createMigrationExport(source({ local: fullLocal }), { now: NOW }),
);

const treeFixture = JSON.parse(
    readFileSync(join(HERE, "tree-session-v0.json"), "utf8"),
);
const practiceTree = {
    version: 0,
    state: { ...treeFixture.state, dirty: true, practicePath: [0] },
};
const tabs = [
    { name: "Game", value: "tab-1", type: "analysis", gameOrigin: { kind: "none" } },
    { name: "Practice", value: "tab-3", type: "play", gameOrigin: { kind: "none" } },
    { name: "Hole", value: "tab-2", type: "analysis", gameOrigin: { kind: "none" } },
];
write(
    "snapshot-v1-session.json",
    createMigrationExport(
        source({
            local: {
                "piece-set": json("staunty"),
                "show-dests": "true",
                "move-highlight": "true",
            },
            session: {
                tabs: json(tabs),
                activeTab: json("tab-1"),
            },
            trees: {
                "tab-1": treeFixture,
                "tab-3": practiceTree,
            },
        }),
        { now: NOW, includeSessionSnapshot: true },
    ),
);

write(
    "snapshot-v1-layout.json",
    createMigrationExport(
        source({
            local: {
                windowsState: json({
                    currentNode: {
                        direction: "row",
                        first: "left",
                        second: {
                            direction: "column",
                            first: "topRight",
                            second: "bottomRight",
                            splitPercentage: 65,
                        },
                        splitPercentage: 42,
                    },
                }),
                compactWindowsState: json({
                    currentNode: {
                        direction: "column",
                        first: "left",
                        second: "topRight",
                        splitPercentage: 55,
                    },
                }),
            },
            session: {
                tabs: json([
                    {
                        name: "Layout Wide",
                        value: "layout-tab-1",
                        type: "analysis",
                        gameOrigin: { kind: "none" },
                    },
                    {
                        name: "Layout Compact",
                        value: "layout-tab-2",
                        type: "analysis",
                        gameOrigin: { kind: "none" },
                    },
                ]),
                activeTab: json("layout-tab-1"),
            },
            trees: {
                "layout-tab-1": treeFixture,
                "layout-tab-2": practiceTree,
            },
        }),
        { now: NOW, includeSessionSnapshot: true },
    ),
);

write(
    "snapshot-v1-minimal.json",
    createMigrationExport(source({}), { now: NOW }),
);

const invalidLocal = {
    "piece-set": json("nonexistent-set"),
    "board-image": json("unknown.svg"),
    "move-notation": json("algebraic"),
    "show-dests": json("yes"),
    "sound-volume": "2.5",
    "puzzle-ratings": json(["high", 2]),
    "coverage-min-games": json("many"),
    "practice-auto-difficulty": json("9"),
    keybinds: json({
        NEW_TAB: { keys: "mod+t" },
        BROKEN: { keys: 42 },
        SAVE_FILE: { keys: "bad key" },
    }),
    "recent-files": json([
        { name: "bad", path: "", type: "game", lastOpened: 1 },
        { name: "wrong-type", path: "/tmp/x.pgn", type: "not-a-type", lastOpened: 2 },
        42,
    ]),
    "document-dir": json(""),
    "databases-dir": "42",
    "mantine-color-scheme": json("purple"),
    windowsState: json([1, 2]),
    "lichess-all-options": json({ ratings: [1500], color: "white" }),
    "lichess-master-options": json({ moves: -1 }),
    "move-highlight": "false",
    "puzzle-theme": json("fork"),
    "i18nextLng": json("fr-FR"),
    "deck-/games/broken.pgn-0": json({ positions: [], missingLogs: true }),
    "deck-/games/badkey.pgn-not-a-game": json(emptyDeck),
    "table-view": json("yes"),
    "game-input-color": json("purple"),
    "game-player1-settings": json({ type: "robot" }),
    "game-player2-settings": json({ type: "engine", engine: { type: "local", path: "" }, go: { t: "Time", c: 1 } }),
    "game-same-time-control": json("yes"),
    "game-opening-book-path": json(""),
    "game-opening-book-enabled": json("yes"),
    "game-opening-book-max-ply": "0",
};
write(
    "snapshot-v1-invalid.json",
    createMigrationExport(source({ local: invalidLocal }), { now: NOW }),
);

const tokenBase = createMigrationExport(
    source({
        local: {
            "piece-set": json("staunty"),
            sessions: json([{ lichess: { accessToken: "token-secret" } }]),
        },
    }),
    { now: NOW },
);
tokenBase.localStorage.sessions = json([
    { lichess: { accessToken: "token-secret" } },
]);
tokenBase.localStorage["access-token"] = "token-secret";
tokenBase.localStorage.keybinds = json({
    NEW_TAB: { keys: "mod+t" },
    LEAK: { keys: "mod+l", accessToken: "token-secret" },
});
tokenBase.localStorage["deck-/games/ok.pgn-0"] = json(emptyDeck);
tokenBase.localStorage["deck-/games/leak.pgn-0"] = json({
    positions: [],
    logs: [],
    accessToken: "token-secret",
});
tokenBase.accessToken = "token-secret";
tokenBase.sessionStorage = {
    tabs: "[]",
    sessionToken: "token-secret",
};
tokenBase.trees = {
    "tab-1": {
        version: 0,
        state: {
            dirty: true,
            root: {
                fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1",
                move: null,
                san: null,
                children: [],
                shapes: [],
                annotations: [],
                comment: "",
                authToken: "token-secret",
            },
        },
    },
};
write("snapshot-v1-token.json", tokenBase);

const unknownVersion = createMigrationExport(source({ local: fullLocal }), { now: NOW });
unknownVersion.version = MIGRATION_EXPORT_VERSION + 1;
write("snapshot-v1-unknown-version.json", unknownVersion);

// Hostile wrong format snapshot (not an exporter output, but keeps the
// format/version rejection contract pinned alongside the others).
write("snapshot-wrong-format.json", {
    format: `${MIGRATION_EXPORT_FORMAT}-old`,
    version: MIGRATION_EXPORT_VERSION,
    exportedAt: NOW.toISOString(),
    localStorage: {},
});

write(
    "snapshot-v1-language-unsupported.json",
    createMigrationExport(
        source({ local: { i18nextLng: "es-ES", "piece-set": json("staunty") } }),
        { now: NOW },
    ),
);

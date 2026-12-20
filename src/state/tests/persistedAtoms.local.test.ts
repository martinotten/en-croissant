import { createStore } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ms } from "@/domain/time/timeControl";
import { sessionsAtom } from "@/state/atoms/accounts";
import { currentDetachedEngineAtom } from "@/state/atoms/boardView";
import { lichessOptionsAtom, masterOptionsAtom } from "@/state/atoms/databasePanel";
import { storedReferenceDbAtom } from "@/state/atoms/databases";
import {
    storedDatabasesDirAtom,
    storedDocumentDirAtom,
    storedEnginesDirAtom,
    storedPuzzlesDirAtom,
} from "@/state/atoms/directories";
import {
    gameInputColorAtom,
    gameOpeningBookEnabledAtom,
    gameOpeningBookMaxPlyAtom,
    gameOpeningBookPathAtom,
    gamePlayer1SettingsAtom,
    gamePlayer2SettingsAtom,
    gameSameTimeControlAtom,
} from "@/state/atoms/game";
import {
    coverageMinGamesAtom,
    deckAtomFamily,
    practiceAutoDifficultyAtom,
} from "@/state/atoms/practice";
import {
    autoSaveAtom,
    defaultPanelTabAtom,
    nativeBarAtom,
    primaryColorAtom,
    showSidebarAtom,
    showTabBarAtom,
    telemetryEnabledAtom,
} from "@/state/atoms/preferences/app";
import {
    autoPromoteAtom,
    boardImageAtom,
    enableBoardScrollAtom,
    eraseDrawablesOnClickAtom,
    flipBoardAfterMoveAtom,
    forcedEnPassantAtom,
    materialDisplayAtom,
    moveHighlightAtom,
    moveInputAtom,
    moveMethodAtom,
    pieceAnimationAtom,
    pieceSetAtom,
    previewBoardOnHoverAtom,
    showArrowsAtom,
    showCoordinatesAtom,
    showConsecutiveArrowsAtom,
    showDestsAtom,
    showVariationArrowsAtom,
    snapArrowsAtom,
} from "@/state/atoms/preferences/board";
import {
    fontSizeAtom,
    moveNotationTypeAtom,
    spellCheckAtom,
    tableViewAtom,
} from "@/state/atoms/preferences/notation";
import { soundCollectionAtom, soundVolumeAtom } from "@/state/atoms/preferences/sound";
import {
    hidePuzzleRatingAtom,
    jumpToNextPuzzleAtom,
    progressivePuzzlesAtom,
    puzzleRatingRangeAtom,
    puzzleThemeAtom,
    selectedPuzzleDbAtom,
    trackPuzzleTimeAtom,
} from "@/state/atoms/puzzles";

// `createZodStorage` warns through the tauri logger, which needs the app invoke.
vi.mock("@tauri-apps/plugin-log", () => ({
    warn: vi.fn<(message: string) => Promise<void>>(),
    error: vi.fn<(message: string) => Promise<void>>(),
}));

// Mirrors `defaultPlayerSettings` in src/state/atoms/game.ts (shared by both player
// settings atoms). Only the default is asserted for those atoms.
const defaultPlayerSettings = {
    type: "human",
    name: "Player",
    timeControl: { milliseconds: ms(180_000), increment: ms(2_000) },
    timeUnit: "m",
    incrementUnit: "s",
};

type PersistedRow = {
    name: string;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    atom: any;
    key: string;
    defaultValue: unknown;
    // undefined means "only check the default"
    setValue?: unknown;
    // sessionsAtom: the set value equals the default, so only the key check is meaningful
    keyOnly?: boolean;
    // atoms created with getOnInit: true (they read storage on first read)
    getOnInit?: boolean;
};

const persistedRows: PersistedRow[] = [
    {
        name: "tableViewAtom",
        atom: tableViewAtom,
        key: "table-view",
        defaultValue: false,
        setValue: true,
    },
    // jsdom has no root font size, so the module-level default resolves to 100
    {
        name: "fontSizeAtom",
        atom: fontSizeAtom,
        key: "font-size",
        defaultValue: 100,
        setValue: 120,
    },
    // quirk: the key is literally "letters", not "move-notation-type"
    {
        name: "moveNotationTypeAtom",
        atom: moveNotationTypeAtom,
        key: "letters",
        defaultValue: "symbols",
        setValue: "lan",
    },
    {
        name: "moveMethodAtom",
        atom: moveMethodAtom,
        key: "move-method",
        defaultValue: "both",
        setValue: "drag",
    },
    {
        name: "pieceAnimationAtom",
        atom: pieceAnimationAtom,
        key: "piece-animation",
        defaultValue: "normal",
        setValue: "fast",
    },
    {
        name: "spellCheckAtom",
        atom: spellCheckAtom,
        key: "spell-check",
        defaultValue: false,
        setValue: true,
    },
    {
        name: "moveInputAtom",
        atom: moveInputAtom,
        key: "move-input",
        defaultValue: false,
        setValue: true,
    },
    {
        name: "showDestsAtom",
        atom: showDestsAtom,
        key: "show-dests",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "moveHighlightAtom",
        atom: moveHighlightAtom,
        key: "move-highlight",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "snapArrowsAtom",
        atom: snapArrowsAtom,
        key: "snap-dests",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "showArrowsAtom",
        atom: showArrowsAtom,
        key: "show-arrows",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "showConsecutiveArrowsAtom",
        atom: showConsecutiveArrowsAtom,
        key: "show-consecutive-arrows",
        defaultValue: false,
        setValue: true,
    },
    {
        name: "showVariationArrowsAtom",
        atom: showVariationArrowsAtom,
        key: "show-variation-arrows",
        defaultValue: false,
        setValue: true,
    },
    {
        name: "eraseDrawablesOnClickAtom",
        atom: eraseDrawablesOnClickAtom,
        key: "erase-drawables-on-click",
        defaultValue: false,
        setValue: true,
    },
    {
        name: "autoPromoteAtom",
        atom: autoPromoteAtom,
        key: "auto-promote",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "autoSaveAtom",
        atom: autoSaveAtom,
        key: "auto-save",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "previewBoardOnHoverAtom",
        atom: previewBoardOnHoverAtom,
        key: "preview-board-on-hover",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "flipBoardAfterMoveAtom",
        atom: flipBoardAfterMoveAtom,
        key: "flip-board-after-move",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "enableBoardScrollAtom",
        atom: enableBoardScrollAtom,
        key: "board-scroll",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "materialDisplayAtom",
        atom: materialDisplayAtom,
        key: "material-display",
        defaultValue: "diff",
        setValue: "all",
    },
    {
        name: "defaultPanelTabAtom",
        atom: defaultPanelTabAtom,
        key: "default-panel-tab",
        defaultValue: "info",
        setValue: "analysis",
        getOnInit: true,
    },
    {
        name: "forcedEnPassantAtom",
        atom: forcedEnPassantAtom,
        key: "forced-ep",
        defaultValue: false,
        setValue: true,
    },
    {
        name: "showCoordinatesAtom",
        atom: showCoordinatesAtom,
        key: "show-coordinates-v2",
        defaultValue: "no",
        setValue: "edge",
        getOnInit: true,
    },
    {
        name: "soundCollectionAtom",
        atom: soundCollectionAtom,
        key: "sound-collection",
        defaultValue: "standard",
        setValue: "other",
        getOnInit: true,
    },
    {
        name: "soundVolumeAtom",
        atom: soundVolumeAtom,
        key: "sound-volume",
        defaultValue: 0.8,
        setValue: 0.5,
        getOnInit: true,
    },
    {
        name: "pieceSetAtom",
        atom: pieceSetAtom,
        key: "piece-set",
        defaultValue: "staunty",
        setValue: "cburnett",
    },
    {
        name: "boardImageAtom",
        atom: boardImageAtom,
        key: "board-image",
        defaultValue: "gray.svg",
        setValue: "blue.png",
    },
    {
        name: "primaryColorAtom",
        atom: primaryColorAtom,
        key: "mantine-primary-color",
        defaultValue: "blue",
        setValue: "red",
    },
    // set value equals the default; only the key check is meaningful
    {
        name: "sessionsAtom",
        atom: sessionsAtom,
        key: "sessions",
        defaultValue: [],
        setValue: [],
        keyOnly: true,
    },
    {
        name: "nativeBarAtom",
        atom: nativeBarAtom,
        key: "native-bar",
        defaultValue: false,
        setValue: true,
    },
    {
        name: "showSidebarAtom",
        atom: showSidebarAtom,
        key: "show-sidebar",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "showTabBarAtom",
        atom: showTabBarAtom,
        key: "show-tabbar",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "telemetryEnabledAtom",
        atom: telemetryEnabledAtom,
        key: "telemetry-enabled",
        defaultValue: true,
        setValue: false,
        getOnInit: true,
    },
    {
        name: "storedDocumentDirAtom",
        atom: storedDocumentDirAtom,
        key: "document-dir",
        defaultValue: "",
        setValue: "/docs",
        getOnInit: true,
    },
    {
        name: "storedDatabasesDirAtom",
        atom: storedDatabasesDirAtom,
        key: "databases-dir",
        defaultValue: "",
        setValue: "/dbs",
        getOnInit: true,
    },
    {
        name: "storedEnginesDirAtom",
        atom: storedEnginesDirAtom,
        key: "engines-dir",
        defaultValue: "",
        setValue: "/engines",
        getOnInit: true,
    },
    {
        name: "storedPuzzlesDirAtom",
        atom: storedPuzzlesDirAtom,
        key: "puzzles-dir",
        defaultValue: "",
        setValue: "/puzzles",
        getOnInit: true,
    },
    {
        name: "storedReferenceDbAtom",
        atom: storedReferenceDbAtom,
        key: "reference-database",
        defaultValue: null,
        setValue: "/ref.db3",
    },
    {
        name: "selectedPuzzleDbAtom",
        atom: selectedPuzzleDbAtom,
        key: "puzzle-db",
        defaultValue: null,
        setValue: "/p.db3",
    },
    {
        name: "gameInputColorAtom",
        atom: gameInputColorAtom,
        key: "game-input-color",
        defaultValue: "white",
        setValue: "black",
    },
    {
        name: "gameSameTimeControlAtom",
        atom: gameSameTimeControlAtom,
        key: "game-same-time-control",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "gameOpeningBookPathAtom",
        atom: gameOpeningBookPathAtom,
        key: "game-opening-book-path",
        defaultValue: null,
        setValue: "/book.bin",
    },
    {
        name: "gameOpeningBookEnabledAtom",
        atom: gameOpeningBookEnabledAtom,
        key: "game-opening-book-enabled",
        defaultValue: false,
        setValue: true,
    },
    {
        name: "gameOpeningBookMaxPlyAtom",
        atom: gameOpeningBookMaxPlyAtom,
        key: "game-opening-book-max-ply",
        defaultValue: 40,
        setValue: 20,
    },
    {
        name: "hidePuzzleRatingAtom",
        atom: hidePuzzleRatingAtom,
        key: "hide-puzzle-rating",
        defaultValue: false,
        setValue: true,
    },
    {
        name: "progressivePuzzlesAtom",
        atom: progressivePuzzlesAtom,
        key: "progressive-puzzles",
        defaultValue: false,
        setValue: true,
    },
    {
        name: "jumpToNextPuzzleAtom",
        atom: jumpToNextPuzzleAtom,
        key: "puzzle-jump-immediately",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "trackPuzzleTimeAtom",
        atom: trackPuzzleTimeAtom,
        key: "track-puzzle-time",
        defaultValue: true,
        setValue: false,
    },
    {
        name: "puzzleRatingRangeAtom",
        atom: puzzleRatingRangeAtom,
        key: "puzzle-ratings",
        defaultValue: [1000, 1500],
        setValue: [800, 1200],
    },
    {
        name: "puzzleThemeAtom",
        atom: puzzleThemeAtom,
        key: "puzzle-theme",
        defaultValue: null,
        setValue: "fork",
    },
    {
        name: "coverageMinGamesAtom",
        atom: coverageMinGamesAtom,
        key: "coverage-min-games",
        defaultValue: 50,
        setValue: 10,
    },
    {
        name: "practiceAutoDifficultyAtom",
        atom: practiceAutoDifficultyAtom,
        key: "practice-auto-difficulty",
        defaultValue: "none",
        setValue: "2",
    },
    {
        name: "currentDetachedEngineAtom",
        atom: currentDetachedEngineAtom,
        key: "detached-engine",
        defaultValue: null,
        setValue: "stockfish",
    },
    // only the default is checked for these two atoms
    {
        name: "gamePlayer1SettingsAtom",
        atom: gamePlayer1SettingsAtom,
        key: "game-player1-settings",
        defaultValue: defaultPlayerSettings,
    },
    {
        name: "gamePlayer2SettingsAtom",
        atom: gamePlayer2SettingsAtom,
        key: "game-player2-settings",
        defaultValue: defaultPlayerSettings,
    },
];

const fullRows = persistedRows.filter((row) => !row.keyOnly && row.setValue !== undefined);
const defaultOnlyRows = persistedRows.filter((row) => row.setValue === undefined);
const keyOnlyRows = persistedRows.filter((row) => row.keyOnly);
const getOnInitRows = persistedRows.filter((row) => row.getOnInit);

beforeEach(() => {
    localStorage.clear();
});

describe("atomWithStorage localStorage atoms", () => {
    it.each(fullRows)("$name", (row) => {
        const store = createStore();
        expect(store.get(row.atom)).toEqual(row.defaultValue);

        store.set(row.atom, row.setValue);
        expect(localStorage.getItem(row.key)).toBe(JSON.stringify(row.setValue));
        expect(sessionStorage.getItem(row.key)).toBeNull();
    });

    it.each(defaultOnlyRows)("$name", (row) => {
        const store = createStore();
        expect(store.get(row.atom)).toEqual(row.defaultValue);
    });

    it.each(keyOnlyRows)("$name", (row) => {
        const store = createStore();
        store.set(row.atom, row.setValue);
        expect(localStorage.getItem(row.key)).toBe(JSON.stringify(row.setValue));
    });

    it("has unique keys across the table", () => {
        const keys = persistedRows.map((row) => row.key);
        expect(new Set(keys).size).toBe(keys.length);
    });
});

describe("getOnInit atoms", () => {
    it.each(getOnInitRows)("$name defaults in a fresh store when localStorage is empty", (row) => {
        const store = createStore();
        expect(store.get(row.atom)).toEqual(row.defaultValue);
    });
});

describe("zod-validated localStorage atoms", () => {
    it("lichessOptionsAtom defaults when localStorage is empty", () => {
        const store = createStore();
        expect(store.get(lichessOptionsAtom)).toEqual({
            ratings: [1000, 1200, 1400, 1600, 1800, 2000, 2200, 2500],
            speeds: ["bullet", "blitz", "rapid", "classical", "correspondence"],
            color: "white",
        });
    });

    it("lichessOptionsAtom writes JSON under its key on set", () => {
        const store = createStore();
        const value = { ...store.get(lichessOptionsAtom), color: "black" as const };
        store.set(lichessOptionsAtom, value);
        expect(localStorage.getItem("lichess-all-options")).toBe(JSON.stringify(value));
    });

    it("masterOptionsAtom defaults when localStorage is empty", () => {
        const store = createStore();
        expect(store.get(masterOptionsAtom)).toEqual({});
    });

    it("masterOptionsAtom writes JSON under its key on set", () => {
        const store = createStore();
        const value = { ...store.get(masterOptionsAtom), moves: 10, topGames: 5 };
        store.set(masterOptionsAtom, value);
        expect(localStorage.getItem("lichess-master-options")).toBe(JSON.stringify(value));
    });
});

describe("deckAtomFamily", () => {
    it("has key deck-f.pgn-2 and the default { positions: [], logs: [] }", () => {
        const deck = deckAtomFamily({ file: "f.pgn", game: 2 });
        const store = createStore();
        expect(store.get(deck)).toEqual({ positions: [], logs: [] });

        const value = { positions: [], logs: [] };
        store.set(deck, value);
        expect(localStorage.getItem("deck-f.pgn-2")).toBe(JSON.stringify(value));
    });

    it("returns the same atom instance for equal args", () => {
        expect(deckAtomFamily({ file: "f.pgn", game: 2 })).toBe(
            deckAtomFamily({ file: "f.pgn", game: 2 }),
        );
    });

    it("keys every deck by both its file and its game", () => {
        const base = deckAtomFamily({ file: "f.pgn", game: 2 });

        // each conjunct has to hold: relaxing either one merges two decks
        expect(base).not.toBe(deckAtomFamily({ file: "g.pgn", game: 2 }));
        expect(base).not.toBe(deckAtomFamily({ file: "f.pgn", game: 3 }));
        expect(deckAtomFamily({ file: "f.pgn", game: 2 })).toBe(base);
    });

    it("resets a deck whose positions or logs do not match the schema", () => {
        const positions = deckAtomFamily({ file: "bad-positions.pgn", game: 1 });
        localStorage.setItem("deck-bad-positions.pgn-1", JSON.stringify({ positions: "nope" }));
        const positionsStore = createStore();
        // atomWithStorage only reads the storage once the atom is mounted
        positionsStore.sub(positions, () => {});
        expect(positionsStore.get(positions)).toEqual({ positions: [], logs: [] });

        const logs = deckAtomFamily({ file: "bad-logs.pgn", game: 1 });
        localStorage.setItem(
            "deck-bad-logs.pgn-1",
            JSON.stringify({ positions: [], logs: [{ state: "x" }] }),
        );
        const logsStore = createStore();
        logsStore.sub(logs, () => {});
        // a review log without a fen is not a log
        expect(logsStore.get(logs)).toEqual({ positions: [], logs: [] });
    });
});

describe("reading values stored before first use", () => {
    const storedRows = fullRows.filter((row) => !row.getOnInit);

    it.each(storedRows)("$name reads a pre-stored value once mounted", (row) => {
        localStorage.setItem(row.key, JSON.stringify(row.setValue));
        const store = createStore();
        store.sub(row.atom, () => {});
        expect(store.get(row.atom)).toEqual(row.setValue);
    });

    it.each(fullRows.filter((row) => row.getOnInit))(
        "$name reads a pre-stored value when its module is first loaded",
        async (row) => {
            localStorage.setItem(row.key, JSON.stringify(row.setValue));
            vi.resetModules();
            const atoms: Record<string, unknown> = Object.assign(
                {},
                ...(await Promise.all([
                    import("@/state/atoms/databasePanel"),
                    import("@/state/atoms/directories"),
                    import("@/state/atoms/preferences/app"),
                    import("@/state/atoms/preferences/board"),
                    import("@/state/atoms/preferences/sound"),
                ])),
            );
            const store = createStore();
            expect(store.get(atoms[row.name] as typeof row.atom)).toEqual(row.setValue);
        },
    );
});

describe("removed 3D preferences", () => {
    it.each([
        "Basic",
        "CubesAndPi",
        "Experimental",
        "Glass",
        "Metal",
        "ModernJade",
        "ModernWood",
        "RedVBlue",
        "Staunton",
        "Trimmed",
        "Wood",
    ])("maps stale 3D piece set %s to the default 2D set", (pieceSet) => {
        localStorage.setItem("piece-set", JSON.stringify(pieceSet));
        const store = createStore();
        store.sub(pieceSetAtom, () => {});
        expect(store.get(pieceSetAtom)).toBe("staunty");
        expect(localStorage.getItem("piece-set")).toBe(JSON.stringify("staunty"));
    });

    it.each([
        "Black-White-Aluminium.png",
        "Brushed-Aluminium.png",
        "China-Blue.png",
        "China-Green.png",
        "China-Grey.png",
        "China-Scarlet.png",
        "China-Yellow.png",
        "Classic-Blue.png",
        "Glass.png",
        "Gold-Silver.png",
        "Green-Glass.png",
        "Jade.png",
        "Light-Wood.png",
        "Marble.png",
        "Power-Coated.png",
        "Purple-Black.png",
        "Rosewood.png",
        "Wax.png",
        "Wood-Glass.png",
        "Woodi.png",
    ])("maps stale 3D board image %s to the default 2D board", (boardImage) => {
        localStorage.setItem("board-image", JSON.stringify(boardImage));
        const store = createStore();
        store.sub(boardImageAtom, () => {});
        expect(store.get(boardImageAtom)).toBe("gray.svg");
        expect(localStorage.getItem("board-image")).toBe(JSON.stringify("gray.svg"));
    });
});

describe("pre-rename player settings", () => {
    it("migrates seconds to milliseconds on read", () => {
        localStorage.setItem(
            "game-player1-settings",
            JSON.stringify({
                type: "human",
                name: "P",
                timeControl: { seconds: 300000, increment: 5000 },
            }),
        );

        const store = createStore();
        store.sub(gamePlayer1SettingsAtom, () => {});

        expect(store.get(gamePlayer1SettingsAtom).timeControl).toEqual({
            milliseconds: ms(300_000),
            increment: ms(5_000),
        });
    });
});

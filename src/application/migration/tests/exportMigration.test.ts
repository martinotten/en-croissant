import { expect, test } from "vitest";
import {
    createMigrationExport,
    MIGRATION_EXCLUDED_CREDENTIAL_KEYS,
    MIGRATION_EXPORT_FORMAT,
    MIGRATION_EXPORT_VERSION,
    MIGRATION_LOCAL_STORAGE_ALLOWLIST,
    MIGRATION_LOCAL_STORAGE_PREFIXES,
    type MigrationExportSource,
    type MigrationStoredTree,
    summarizeMigrationExport,
} from "../exportMigration";

const NOW = new Date("2026-12-19T12:34:56.000Z");

function source(options: {
    local?: Record<string, string>;
    session?: Record<string, string>;
    trees?: Record<string, MigrationStoredTree>;
}): MigrationExportSource {
    const local = new Map(Object.entries(options.local ?? {}));
    const session = new Map(Object.entries(options.session ?? {}));
    const trees = new Map(Object.entries(options.trees ?? {}));
    return {
        localStorage: { getItem: (key) => local.get(key) ?? null },
        sessionStorage: { getItem: (key) => session.get(key) ?? null },
        trees: { getItem: (key) => trees.get(key) ?? null },
    };
}

test("exports versioned storage using an explicit allowlist", () => {
    const data = createMigrationExport(
        source({
            local: {
                keybinds: '{"NEW_TAB":{"keys":"mod+t"}}',
                "recent-files": "[]",
                "document-dir": '"/games"',
                "databases-dir": '"/databases"',
                "engines-dir": '"/engines"',
                "puzzles-dir": '"/puzzles"',
                "move-method": '"drag"',
                unknown: "should-not-export",
            },
        }),
        { now: NOW },
    );

    expect(data).toEqual({
        format: MIGRATION_EXPORT_FORMAT,
        version: MIGRATION_EXPORT_VERSION,
        exportedAt: "2026-12-19T12:34:56.000Z",
        localStorage: {
            "document-dir": '"/games"',
            "databases-dir": '"/databases"',
            "engines-dir": '"/engines"',
            "move-method": '"drag"',
            "puzzles-dir": '"/puzzles"',
            "recent-files": "[]",
            keybinds: '{"NEW_TAB":{"keys":"mod+t"}}',
        },
    });
    expect(data).not.toHaveProperty("sessionStorage");
    expect(data).not.toHaveProperty("trees");
});

test("never exports account sessions or their access tokens", () => {
    const token = "lip_secret_token_123";
    const data = createMigrationExport(
        source({
            local: {
                sessions: JSON.stringify([{ lichess: { accessToken: token, username: "user" } }]),
                keybinds: "{}",
            },
            session: {
                tabs: "[]",
                lichess_player_alias: "user",
                secret: token,
            },
        }),
        { now: NOW, includeSessionSnapshot: true },
    );

    const serialized = JSON.stringify(data);
    expect(serialized).not.toContain(token);
    expect(serialized).not.toContain("sessions");
    expect(serialized).not.toContain("lichess_player_alias");
    expect(data.localStorage).toEqual({ keybinds: "{}" });
    expect(data.sessionStorage).toEqual({ tabs: "[]" });
    for (const key of MIGRATION_EXCLUDED_CREDENTIAL_KEYS) {
        expect(MIGRATION_LOCAL_STORAGE_ALLOWLIST).not.toContain(key);
    }
});

test("keeps the session snapshot opt-in and reads pending trees for open tabs", () => {
    const tree = { version: 0, state: { dirty: true, root: { san: "e4" } } };
    const data = source({
        session: {
            tabs: JSON.stringify([
                { value: "tab-b" },
                { value: "tab-a" },
                { value: "tab-b" },
                { value: 42 },
            ]),
            activeTab: '"tab-b"',
            "expanded-directories": '["/games"]',
        },
        trees: { "tab-a": tree, "tab-b": { version: 0, state: { dirty: false } } },
    });

    const withoutSnapshot = createMigrationExport(data, { now: NOW });
    expect(withoutSnapshot).not.toHaveProperty("sessionStorage");
    expect(withoutSnapshot).not.toHaveProperty("trees");
    expect(withoutSnapshot).not.toHaveProperty("missingTrees");

    const withSnapshot = createMigrationExport(data, { now: NOW, includeSessionSnapshot: true });
    expect(withSnapshot.sessionStorage).toEqual({
        activeTab: '"tab-b"',
        tabs: JSON.stringify([
            { value: "tab-b" },
            { value: "tab-a" },
            { value: "tab-b" },
            { value: 42 },
        ]),
    });
    expect(withSnapshot.trees).toEqual({
        "tab-a": tree,
        "tab-b": { version: 0, state: { dirty: false } },
    });
    expect(withSnapshot.missingTrees).toEqual([]);
});

test("reports open tab sessions whose trees were already discarded", () => {
    const data = createMigrationExport(
        source({
            session: {
                tabs: JSON.stringify([{ value: "gone" }, { value: "present" }]),
            },
            trees: { present: { version: 0, state: { dirty: false } } },
        }),
        { now: NOW, includeSessionSnapshot: true },
    );

    expect(data.trees).toEqual({ present: { version: 0, state: { dirty: false } } });
    expect(data.missingTrees).toEqual(["gone"]);
    expect(summarizeMigrationExport(data)).toEqual({
        localEntries: 0,
        snapshotIncluded: true,
        treeCount: 1,
        missingTreeCount: 1,
    });
});

test("survives malformed tabs and clones the captured tree", () => {
    const tree = { version: 0, state: { dirty: true } };
    const malformed = createMigrationExport(source({ session: { tabs: "{broken" } }), {
        now: NOW,
        includeSessionSnapshot: true,
    });
    expect(malformed.sessionStorage).toEqual({ tabs: "{broken" });
    expect(malformed.trees).toEqual({});
    expect(malformed.missingTrees).toEqual([]);

    const captured = createMigrationExport(
        source({
            session: { tabs: JSON.stringify([{ value: "tab" }]) },
            trees: { tab: tree },
        }),
        { now: NOW, includeSessionSnapshot: true },
    );
    tree.state.dirty = false;
    expect(captured.trees?.tab.state).toEqual({ dirty: true });
});

function enumerableStorage(values: Record<string, string>) {
    const keys = Object.keys(values);
    return {
        getItem: (key: string) => values[key] ?? null,
        get length() {
            return keys.length;
        },
        key: (index: number) => keys[index] ?? null,
    };
}

test("exports practice decks and the interface language", () => {
    const deck = JSON.stringify({ positions: [{ fen: "x" }], logs: [] });
    const data = createMigrationExport(
        {
            localStorage: enumerableStorage({
                "deck-/games/rep.pgn-0": deck,
                "deck-/games/rep.pgn-3": "{}",
                i18nextLng: "de-DE",
                "decks-unrelated": "no",
                sessions: "[]",
            }),
            sessionStorage: { getItem: () => null },
            trees: { getItem: () => null },
        },
        { now: NOW },
    );

    expect(data.localStorage).toEqual({
        "deck-/games/rep.pgn-0": deck,
        "deck-/games/rep.pgn-3": "{}",
        i18nextLng: "de-DE",
    });
    expect(MIGRATION_LOCAL_STORAGE_PREFIXES.some((prefix) => "sessions".startsWith(prefix))).toBe(
        false,
    );
});

test("skips prefixed keys when the storage cannot be enumerated", () => {
    const data = createMigrationExport(
        source({ local: { "deck-a.pgn-0": "{}", keybinds: "{}" } }),
        { now: NOW },
    );
    expect(data.localStorage).toEqual({ keybinds: "{}" });
});

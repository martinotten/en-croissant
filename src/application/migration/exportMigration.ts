/**
 * Phase 1 data migration export contract (GPUI-MIGRATION.md).
 *
 * The export is an explicit allowlist of local preferences plus an optional,
 * opt-in snapshot of open tabs and trees. Account sessions are deliberately
 * absent: they contain Lichess access tokens (`src/utils/session.ts`) and the
 * native app requires reauthentication through the OS credential store.
 */
export const MIGRATION_EXPORT_FORMAT = "encroissant-migration" as const;
export const MIGRATION_EXPORT_VERSION = 1 as const;

/**
 * Keys safe to move to the native app. Keep this explicit: new storage keys
 * must be reviewed before they can leave the browser profile.
 */
export const MIGRATION_LOCAL_STORAGE_ALLOWLIST = [
    // App and board preferences.
    "mantine-color-scheme",
    "mantine-primary-color",
    "native-bar",
    "show-sidebar",
    "show-tabbar",
    "telemetry-enabled",
    "auto-save",
    "default-panel-tab",
    "move-method",
    "piece-animation",
    "move-input",
    "show-dests",
    "move-highlight",
    "snap-dests",
    "show-arrows",
    "show-consecutive-arrows",
    "show-variation-arrows",
    "erase-drawables-on-click",
    "auto-promote",
    "board-scroll",
    "material-display",
    "forced-ep",
    "show-coordinates-v2",
    "piece-set",
    "board-image",
    "is-3d",
    "preview-board-on-hover",
    "flip-board-after-move",
    // Notation and sound.
    "table-view",
    "font-size",
    "letters",
    "move-notation",
    "spell-check",
    "sound-collection",
    "sound-volume",
    // Game defaults.
    "game-input-color",
    "game-player1-settings",
    "game-player2-settings",
    "game-same-time-control",
    "game-opening-book-path",
    "game-opening-book-enabled",
    "game-opening-book-max-ply",
    // Practice and puzzle preferences.
    "coverage-min-games",
    "practice-auto-difficulty",
    "puzzle-db",
    "hide-puzzle-rating",
    "progressive-puzzles",
    "puzzle-jump-immediately",
    "track-puzzle-time",
    "puzzle-ratings",
    "puzzle-theme",
    // Panel and layout preferences.
    "reference-database",
    "lichess-all-options",
    "lichess-master-options",
    "detached-engine",
    "report-settings",
    "windowsState",
    "compactWindowsState",
    // Keybindings, recent files and custom directories.
    "keybinds",
    "recent-files",
    "document-dir",
    "databases-dir",
    "engines-dir",
    "puzzles-dir",
    // Interface language (i18next-browser-languagedetector's default key).
    "i18nextLng",
] as const;

export type MigrationLocalStorageKey = (typeof MIGRATION_LOCAL_STORAGE_ALLOWLIST)[number];

/**
 * Key families stored under dynamic names. `deck-<file>-<game>` holds the
 * spaced-repetition practice deck of one repertoire game
 * (`src/state/atoms/practice.ts`); losing it would reset the user's review
 * schedule.
 */
export const MIGRATION_LOCAL_STORAGE_PREFIXES = ["deck-"] as const;

export const MIGRATION_SESSION_STORAGE_ALLOWLIST = ["tabs", "activeTab"] as const;

/** Credential-bearing keys that must never be read into an export. */
export const MIGRATION_EXCLUDED_CREDENTIAL_KEYS = ["sessions"] as const;

export interface MigrationStorageReader {
    getItem(key: string): string | null;
    /** Enumeration, as on the Web Storage API; needed for prefixed keys. */
    readonly length?: number;
    key?(index: number): string | null;
}

export interface MigrationStoredTree {
    version?: number;
    state: unknown;
}

export interface MigrationTreeReader {
    getItem(tabId: string): MigrationStoredTree | null;
}

export interface MigrationExportSource {
    localStorage: MigrationStorageReader;
    sessionStorage: MigrationStorageReader;
    trees: MigrationTreeReader;
}

export interface MigrationExportOptions {
    /** Opt-in snapshot of open tabs and their trees. Defaults to false. */
    includeSessionSnapshot?: boolean;
    now?: Date;
}

export interface MigrationExport {
    format: typeof MIGRATION_EXPORT_FORMAT;
    version: typeof MIGRATION_EXPORT_VERSION;
    exportedAt: string;
    localStorage: Record<string, string>;
    /** Present only when the explicit session snapshot was requested. */
    sessionStorage?: Record<string, string>;
    /** Present only with the snapshot; includes pending tree writes. */
    trees?: Record<string, MigrationStoredTree>;
    /** Open tab ids whose tree session was already discarded or unreadable. */
    missingTrees?: string[];
}

function parseOpenTabIds(rawTabs: string | null): string[] {
    if (!rawTabs) return [];
    try {
        const parsed: unknown = JSON.parse(rawTabs);
        if (!Array.isArray(parsed)) return [];
        const ids = new Set<string>();
        for (const tab of parsed) {
            if (
                typeof tab === "object" &&
                tab !== null &&
                "value" in tab &&
                typeof tab.value === "string" &&
                tab.value.length > 0
            ) {
                ids.add(tab.value);
            }
        }
        return [...ids].sort();
    } catch {
        return [];
    }
}

function readAllowlistedValues(
    source: MigrationStorageReader,
    keys: readonly string[],
): Record<string, string> {
    const values: Record<string, string> = {};
    for (const key of [...keys].sort()) {
        const value = source.getItem(key);
        if (value !== null) {
            values[key] = value;
        }
    }
    return values;
}

function readPrefixedValues(
    source: MigrationStorageReader,
    prefixes: readonly string[],
): Record<string, string> {
    const values: Record<string, string> = {};
    if (source.key === undefined || source.length === undefined) return values;
    const keys: string[] = [];
    for (let index = 0; index < source.length; index++) {
        const key = source.key(index);
        if (key !== null && prefixes.some((prefix) => key.startsWith(prefix))) keys.push(key);
    }
    for (const key of keys.sort()) {
        const value = source.getItem(key);
        if (value !== null) values[key] = value;
    }
    return values;
}

function cloneTree(tree: MigrationStoredTree): MigrationStoredTree {
    return JSON.parse(JSON.stringify(tree)) as MigrationStoredTree;
}

/**
 * Build the versioned export from current storage. The session snapshot is
 * opt-in and reads trees through the pending-first tree reader so a debounced
 * edit is not lost; sessions that were already removed cannot be recovered.
 */
export function createMigrationExport(
    source: MigrationExportSource,
    options: MigrationExportOptions = {},
): MigrationExport {
    const now = options.now ?? new Date();
    const result: MigrationExport = {
        format: MIGRATION_EXPORT_FORMAT,
        version: MIGRATION_EXPORT_VERSION,
        exportedAt: now.toISOString(),
        localStorage: {
            ...readAllowlistedValues(source.localStorage, MIGRATION_LOCAL_STORAGE_ALLOWLIST),
            ...readPrefixedValues(source.localStorage, MIGRATION_LOCAL_STORAGE_PREFIXES),
        },
    };

    if (!options.includeSessionSnapshot) {
        return result;
    }

    const sessionStorage = readAllowlistedValues(
        source.sessionStorage,
        MIGRATION_SESSION_STORAGE_ALLOWLIST,
    );
    const treeIds = parseOpenTabIds(sessionStorage.tabs ?? null);
    const trees: Record<string, MigrationStoredTree> = {};
    const missingTrees: string[] = [];

    for (const tabId of treeIds) {
        const tree = source.trees.getItem(tabId);
        if (tree === null) {
            missingTrees.push(tabId);
        } else {
            trees[tabId] = cloneTree(tree);
        }
    }

    result.sessionStorage = sessionStorage;
    result.trees = trees;
    result.missingTrees = missingTrees;
    return result;
}

export interface MigrationExportSummary {
    localEntries: number;
    snapshotIncluded: boolean;
    treeCount: number;
    missingTreeCount: number;
}

export function summarizeMigrationExport(data: MigrationExport): MigrationExportSummary {
    return {
        localEntries: Object.keys(data.localStorage).length,
        snapshotIncluded: data.sessionStorage !== undefined,
        treeCount: Object.keys(data.trees ?? {}).length,
        missingTreeCount: data.missingTrees?.length ?? 0,
    };
}

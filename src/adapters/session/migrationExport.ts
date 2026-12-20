import { save } from "@tauri-apps/plugin-dialog";
import { writeTextFile } from "@tauri-apps/plugin-fs";
import {
    createMigrationExport,
    type MigrationExport,
    summarizeMigrationExport,
    type MigrationExportSummary,
} from "@/application/migration/exportMigration";
import { treeSessionStorage } from "./treeSessionStorage";

export interface MigrationExportFileOptions {
    includeSessionSnapshot?: boolean;
    now?: Date;
}

export interface MigrationExportFileApi {
    save(options: {
        defaultPath: string;
        filters: { name: string; extensions: string[] }[];
    }): Promise<string | null>;
    writeTextFile(path: string, contents: string): Promise<void>;
}

const tauriMigrationExportApi: MigrationExportFileApi = {
    save: (options) => save(options),
    writeTextFile: (path, contents) => writeTextFile(path, contents),
};

export type MigrationExportFileResult =
    | { status: "cancelled" }
    | { status: "exported"; path: string; summary: MigrationExportSummary };

export function migrationExportFilename(now: Date = new Date()): string {
    return `en-croissant-migration-${now.toISOString().slice(0, 10)}.json`;
}

/**
 * Read the current profile. Local storage is allowlisted by the application
 * layer; tree reads go through `treeSessionStorage.getItem`, which returns
 * pending debounced writes before they reach `sessionStorage`.
 */
export function buildMigrationExport(options: MigrationExportFileOptions = {}): MigrationExport {
    return createMigrationExport(
        {
            localStorage,
            sessionStorage,
            trees: treeSessionStorage,
        },
        {
            includeSessionSnapshot: options.includeSessionSnapshot,
            now: options.now,
        },
    );
}

/**
 * Capture the export before opening the save dialog so an opt-in snapshot
 * records the profile at the moment the user asked for it. The JSON is then
 * written to the chosen path.
 */
export async function exportMigrationFile(
    options: MigrationExportFileOptions = {},
    api: MigrationExportFileApi = tauriMigrationExportApi,
): Promise<MigrationExportFileResult> {
    const now = options.now ?? new Date();
    const data = buildMigrationExport({ ...options, now });
    const contents = `${JSON.stringify(data, null, 2)}\n`;

    const path = await api.save({
        defaultPath: migrationExportFilename(now),
        filters: [{ name: "Migration export", extensions: ["json"] }],
    });
    if (!path) {
        return { status: "cancelled" };
    }

    await api.writeTextFile(path, contents);
    return { status: "exported", path, summary: summarizeMigrationExport(data) };
}

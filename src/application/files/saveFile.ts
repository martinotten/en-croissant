import type { CommandError } from "@/application/errors";
import type { FileMetadata } from "@/application/files/types";
import type { GameOrigin, Tab } from "@/application/tabs/types";
import type { GameHeaders } from "@/domain/game/headers";
import { getGameName } from "@/domain/tree";

export type SaveFileCommandResult = { status: "ok" } | { status: "error"; error: CommandError };

export interface SaveFilePort {
    resolvePath(directory: string, filename: string): Promise<string>;
    choosePath(defaultPath: string): Promise<string | null>;
    copyFile(source: string, destination: string): Promise<void>;
    writeGame(path: string, gameNumber: number, pgn: string): Promise<SaveFileCommandResult>;
    writeDatabaseGame(
        database: string,
        gameId: number,
        pgn: string,
    ): Promise<SaveFileCommandResult>;
}

export interface SaveFileStatePort {
    saveTree(): void;
    updateTabOrigin(tabId: string, origin: GameOrigin): void;
}

export interface SaveFileInput {
    directory: string;
    tab?: Pick<Tab, "value" | "gameOrigin">;
    headers: GameHeaders;
    pgn: string;
    isUserSave?: boolean;
}

export type SaveFileOutcome =
    | { status: "saved" }
    | { status: "cancelled" }
    | { status: "command-error"; error: CommandError };

const INVALID_FILENAME_CHARS = /[\\/:*?"<>|]+/g;

export function getDefaultGameFilename(headers: GameHeaders, now?: Date): string {
    const baseName = getGameName(headers).trim();
    const date = headers.date?.trim() || "";
    const hasUsableBase = baseName.length > 0 && baseName !== "Unknown";
    const hasUsableDate = Boolean(date) && date !== "????.??.??" && date !== "????.??";

    let filename = hasUsableBase ? baseName : "";
    if (hasUsableDate) {
        filename = filename ? `${date}_${filename}` : date;
    }

    filename = filename.replace(INVALID_FILENAME_CHARS, " ").replace(/\s+/g, " ").trim();
    if (filename.length > 0) return filename;

    const iso = (now ?? new Date()).toISOString();
    return `${iso.slice(0, 10)}_${iso.slice(11, 16).replace(":", ".")}_analysis`;
}

type FileOrigin = Extract<GameOrigin, { kind: "file" | "temp_file" }>;

type FileTarget = {
    filePath: string;
    gameNumber: number;
    newOrigin?: GameOrigin;
};

function asFileOrigin(origin: GameOrigin | undefined): FileOrigin | undefined {
    return origin?.kind === "file" || origin?.kind === "temp_file" ? origin : undefined;
}

function fileMetadata(filePath: string, numGames: number, now: () => Date): FileMetadata {
    return {
        type: "file",
        name: filePath,
        path: filePath,
        numGames,
        metadata: { tags: [], type: "game" },
        lastModified: now().getTime(),
    };
}

async function saveToDatabase(
    origin: Extract<GameOrigin, { kind: "database" }>,
    input: SaveFileInput,
    port: SaveFilePort,
    state: SaveFileStatePort,
): Promise<SaveFileOutcome> {
    const written = await port.writeDatabaseGame(origin.database, origin.gameId, input.pgn);
    if (written.status === "error") return { status: "command-error", error: written.error };
    state.saveTree();
    return { status: "saved" };
}

async function chooseFileTarget(
    input: SaveFileInput,
    tempOrigin: FileOrigin | undefined,
    port: SaveFilePort,
    now: () => Date,
): Promise<FileTarget | SaveFileOutcome> {
    const defaultPath = await port.resolvePath(
        input.directory,
        `${getDefaultGameFilename(input.headers, now())}.pgn`,
    );
    const choice = await port.choosePath(defaultPath);
    if (choice === null) return { status: "cancelled" };
    const filePath = choice.endsWith(".pgn") ? choice : `${choice}.pgn`;
    if (tempOrigin) await port.copyFile(tempOrigin.file.path, filePath);
    const gameNumber = tempOrigin?.gameNumber ?? 0;
    return {
        filePath,
        gameNumber,
        newOrigin: {
            kind: "file",
            gameNumber,
            file: fileMetadata(filePath, tempOrigin?.file.numGames ?? 1, now),
        },
    };
}

async function resolveFileTarget(
    input: SaveFileInput,
    origin: GameOrigin | undefined,
    port: SaveFilePort,
    now: () => Date,
): Promise<FileTarget | SaveFileOutcome> {
    const fileOrigin = asFileOrigin(origin);
    const isTempFile = origin?.kind === "temp_file";
    // Reuse the path of an existing file, unless the user explicitly saves a temp file.
    if (fileOrigin && !(isTempFile && input.isUserSave)) {
        return { filePath: fileOrigin.file.path, gameNumber: fileOrigin.gameNumber };
    }
    return chooseFileTarget(input, isTempFile ? fileOrigin : undefined, port, now);
}

export async function saveFile(
    input: SaveFileInput,
    port: SaveFilePort,
    state: SaveFileStatePort,
    now: () => Date = () => new Date(),
): Promise<SaveFileOutcome> {
    const origin = input.tab?.gameOrigin;
    if (origin?.kind === "database") return saveToDatabase(origin, input, port, state);

    const target = await resolveFileTarget(input, origin, port, now);
    if ("status" in target) return target;

    const written = await port.writeGame(target.filePath, target.gameNumber, input.pgn);
    if (written.status === "error") return { status: "command-error", error: written.error };
    if (target.newOrigin && input.tab) state.updateTabOrigin(input.tab.value, target.newOrigin);
    state.saveTree();
    return { status: "saved" };
}

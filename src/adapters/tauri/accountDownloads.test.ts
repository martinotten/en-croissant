import { writeTextFile } from "@tauri-apps/plugin-fs";
import { error, info } from "@tauri-apps/plugin-log";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { commands, events } from "@/bindings";
import {
    tauriAccountFiles,
    tauriAccountLog,
    tauriAccountProgress,
    tauriLichessDownload,
} from "./accountDownloads";

vi.mock("@tauri-apps/api/path", () => ({
    resolve: vi.fn<(path: string, name: string) => Promise<string>>(async (...parts) =>
        parts.join("/"),
    ),
}));
vi.mock("@tauri-apps/plugin-fs", () => ({
    writeTextFile: vi.fn<(path: string, contents: string) => Promise<void>>(async () => undefined),
}));
vi.mock("@tauri-apps/plugin-log", () => ({
    error: vi.fn<(message: string) => Promise<void>>(async () => undefined),
    info: vi.fn<(message: string) => Promise<void>>(async () => undefined),
}));
vi.mock("@/bindings", () => ({
    commands: {
        downloadFile: vi.fn<(...args: unknown[]) => Promise<void>>(async () => undefined),
    },
    events: {
        progressEvent: {
            emit: vi.fn<(payload: unknown) => Promise<void>>(async () => undefined),
        },
    },
}));
vi.mock("@/utils/directories", () => ({
    getDatabasesDir: vi.fn<() => Promise<string>>(async () => "/databases"),
}));

beforeEach(() => {
    vi.clearAllMocks();
});

describe("tauriAccountFiles", () => {
    it("resolves a path inside the databases directory", async () => {
        await expect(tauriAccountFiles.pathFor("lichess.pgn")).resolves.toBe(
            "/databases/lichess.pgn",
        );
    });

    it("clears a file", async () => {
        await tauriAccountFiles.clear("/databases/lichess.pgn");

        expect(writeTextFile).toHaveBeenCalledOnce();
        expect(writeTextFile).toHaveBeenCalledWith("/databases/lichess.pgn", "", { append: false });
    });

    it("appends to a file", async () => {
        await tauriAccountFiles.append("/databases/lichess.pgn", '[Event "x"]\n');

        expect(writeTextFile).toHaveBeenCalledOnce();
        expect(writeTextFile).toHaveBeenCalledWith("/databases/lichess.pgn", '[Event "x"]\n', {
            append: true,
        });
    });

    it("propagates a rejected write to the caller", async () => {
        vi.mocked(writeTextFile).mockRejectedValueOnce(new Error("disk full"));

        await expect(tauriAccountFiles.append("/databases/lichess.pgn", "x")).rejects.toThrow(
            "disk full",
        );
    });
});

describe("tauriAccountProgress", () => {
    it("emits a progress event", () => {
        tauriAccountProgress.emit("job-1", 0.5);

        expect(events.progressEvent.emit).toHaveBeenCalledWith({
            id: "job-1",
            progress: 0.5,
            finished: false,
        });
    });
});

describe("tauriAccountLog", () => {
    it("forwards info and error messages", () => {
        tauriAccountLog.info("downloading");
        tauriAccountLog.error("failed");

        expect(info).toHaveBeenCalledWith("downloading");
        expect(error).toHaveBeenCalledWith("failed");
    });
});

describe("tauriLichessDownload", () => {
    it("writes the games into the databases directory", async () => {
        await tauriLichessDownload.download({
            username: "alice",
            url: "https://lichess.org/api/games/user/alice",
            token: "secret",
            totalSize: 42,
        });

        expect(commands.downloadFile).toHaveBeenCalledExactlyOnceWith(
            "lichess_alice",
            "https://lichess.org/api/games/user/alice",
            "/databases/alice_lichess.pgn",
            "secret",
            null,
            42,
        );
    });

    it("passes no token when none is given", async () => {
        await tauriLichessDownload.download({
            username: "bob",
            url: "https://lichess.org/api/games/user/bob",
            totalSize: 0,
        });

        expect(commands.downloadFile).toHaveBeenCalledWith(
            "lichess_bob",
            "https://lichess.org/api/games/user/bob",
            "/databases/bob_lichess.pgn",
            null,
            null,
            0,
        );
    });
});

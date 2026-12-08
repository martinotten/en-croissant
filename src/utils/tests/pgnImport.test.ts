import { expect, test, vi } from "vitest";
import { CommandError } from "@/application/errors";
import { parsePGN } from "../pgnImport";

const { lexPgn } = vi.hoisted(() => ({
    lexPgn: vi.fn<(pgn: string) => Promise<{ status: "ok"; data: unknown[] }>>(),
}));

vi.mock("@/bindings", () => ({ commands: { lexPgn } }));
vi.mock("@tauri-apps/plugin-log", () => ({
    error: vi.fn<(message: string) => Promise<void>>(),
}));
vi.mock("@/adapters/feedback/mantineFeedback", () => ({
    mantineFeedback: { show: vi.fn<(id: unknown, notification: unknown) => void>() },
}));

type HeaderToken = {
    type: "Header";
    value: { tag: string; value: string };
};

function headerTokens(headers: Record<string, string>): HeaderToken[] {
    return Object.entries(headers).map(([tag, value]) => ({
        type: "Header",
        value: { tag, value },
    }));
}

async function parsePGNHeaders(headers: Record<string, string>) {
    lexPgn.mockResolvedValue({ status: "ok", data: headerTokens(headers) });
    return (await parsePGN("")).headers;
}

test("unusable PGN rating tags become unrated", async () => {
    for (const value of ["?", "??", "-", "0", "", "N/A", "unrated", "invalid", "-5", "999999"]) {
        const headers = await parsePGNHeaders({ WhiteElo: value, BlackElo: value });
        expect(headers.white_elo).toBe(0);
        expect(headers.black_elo).toBe(0);
    }
});

test("numeric PGN rating tags are trimmed and parsed", async () => {
    for (const [value, expected] of [
        ["2100", 2100],
        ["02300", 2300],
        ["+2100", 2100],
        [" 2100 ", 2100],
    ] as const) {
        const headers = await parsePGNHeaders({ WhiteElo: value, BlackElo: value });
        expect(headers.white_elo).toBe(expected);
        expect(headers.black_elo).toBe(expected);
    }
});

test("absent PGN rating tags stay unknown", async () => {
    const headers = await parsePGNHeaders({ White: "White", Black: "Black" });
    expect(headers.white_elo).toBeUndefined();
    expect(headers.black_elo).toBeUndefined();
});

test("parsePGN rethrows errors that are not command failures", async () => {
    lexPgn.mockRejectedValueOnce(new TypeError("boom"));

    await expect(parsePGN("1. e4")).rejects.toThrow("boom");
});

test("parsePGN maps command failures to an error result", async () => {
    lexPgn.mockRejectedValueOnce(new CommandError("db gone"));

    const err = await parsePGN("1. e4").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    // unwrap rethrows a plain Error, not the CommandError itself
    expect((err as Error).name).toBe("Error");
});

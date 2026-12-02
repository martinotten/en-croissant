import { describe, expect, it, vi } from "vitest";
import type { Token } from "@/bindings";
import { createTauriPgnLexer } from "./pgnLexer";

const tokens: Token[] = [
    { type: "ParenOpen" },
    { type: "ParenClose" },
    { type: "Comment", value: "note" },
    { type: "San", value: "e4" },
    { type: "Nag", value: "1" },
    { type: "Outcome", value: "1-0" },
    { type: "Header", value: { tag: "Event", value: "Test" } },
];

describe("createTauriPgnLexer", () => {
    it("maps every token variant into the domain type", async () => {
        const lexPgn = vi.fn<() => Promise<{ status: "ok"; data: Token[] }>>(async () => ({
            status: "ok",
            data: tokens,
        }));
        const lexer = createTauriPgnLexer(lexPgn as never);

        await expect(lexer.lex("[Event \"Test\"] 1. e4 $1 (1. d4) 1-0")).resolves.toEqual([
            { type: "ParenOpen" },
            { type: "ParenClose" },
            { type: "Comment", value: "note" },
            { type: "San", value: "e4" },
            { type: "Nag", value: "1" },
            { type: "Outcome", value: "1-0" },
            { type: "Header", value: { tag: "Event", value: "Test" } },
        ]);
        expect(lexPgn).toHaveBeenCalledWith("[Event \"Test\"] 1. e4 $1 (1. d4) 1-0");
    });

    it("throws the command error on a failed lex", async () => {
        const lexer = createTauriPgnLexer(
            vi.fn(async () => ({ status: "error" as const, error: "bad pgn" })) as never,
        );

        await expect(lexer.lex("(")).rejects.toThrow("bad pgn");
    });
});

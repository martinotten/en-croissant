import { describe, expect, it, vi } from "vitest";
import type { PgnToken } from "@/domain/pgn/types";
import { importPgn } from "../importPgn";

const gameTokens: PgnToken[] = [
    { type: "Header", value: { tag: "White", value: "Alice" } },
    { type: "Header", value: { tag: "Black", value: "Bob" } },
    { type: "San", value: "e4" },
    { type: "Outcome", value: "*" },
];

describe("importPgn", () => {
    it("hands the lexer's tokens to the PGN parser", async () => {
        const lexer = {
            lex: vi.fn<(pgn: string) => Promise<PgnToken[]>>().mockResolvedValue(gameTokens),
        };

        const tree = await importPgn("1. e4 *", lexer);

        expect(lexer.lex).toHaveBeenCalledExactlyOnceWith("1. e4 *");
        expect(tree.headers.white).toBe("Alice");
        expect(tree.headers.result).toBe("*");
        expect(tree.root.children[0]?.san).toBe("e4");
    });

    it("forwards the initial FEN to the parser", async () => {
        const lexer = {
            lex: vi.fn<(pgn: string) => Promise<PgnToken[]>>().mockResolvedValue([]),
        };

        const tree = await importPgn("", lexer, "4k3/8/8/8/8/8/8/4K3 w - - 0 1");

        expect(tree.root.fen).toBe("4k3/8/8/8/8/8/8/4K3 w - - 0 1");
    });

    it("propagates lexer failures", async () => {
        const lexer = {
            lex: vi
                .fn<(pgn: string) => Promise<PgnToken[]>>()
                .mockRejectedValue(new TypeError("boom")),
        };

        await expect(importPgn("1. e4", lexer)).rejects.toThrow("boom");
    });
});

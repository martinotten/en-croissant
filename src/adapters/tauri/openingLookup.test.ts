import { expect, test, vi } from "vitest";
import { parsePgnTokens } from "@/domain/pgn/parser";
import { getOpening } from "./openingLookup";

const { getOpeningFromFens } = vi.hoisted(() => ({
    getOpeningFromFens:
        vi.fn<
            (
                fens: string[],
            ) => Promise<{ status: "ok"; data: string } | { status: "error"; error: string }>
        >(),
}));

vi.mock("@/bindings", () => ({ commands: { getOpeningFromFens } }));

const san = (value: string) => ({ type: "San" as const, value });

function tree(...moves: string[]) {
    return parsePgnTokens(moves.map(san));
}

test("getOpening collects the fens along the position", async () => {
    getOpeningFromFens.mockResolvedValue({ status: "ok", data: "Sicilian Defense" });
    const parsed = tree("e4", "e5", "Nf3");

    await expect(getOpening(parsed.root, [0, 0])).resolves.toBe("Sicilian Defense");
    expect(getOpeningFromFens).toHaveBeenCalledWith([
        parsed.root.fen,
        parsed.root.children[0].fen,
        parsed.root.children[0].children[0].fen,
    ]);
});

test("getOpening stops at a missing child and reports failures", async () => {
    getOpeningFromFens.mockResolvedValue({ status: "error", error: "boom" });
    const parsed = tree("e4");

    await expect(getOpening(parsed.root, [3, 4])).resolves.toBe("");
    expect(getOpeningFromFens).toHaveBeenCalledWith([parsed.root.fen]);
});

test("getOpening over-reads a child index past the last child", async () => {
    getOpeningFromFens.mockResolvedValue({ status: "error", error: "boom" });
    const parsed = tree("e4", "e5");

    // Position [0, 1]: the second index is past e4's only child (e5).
    await expect(getOpening(parsed.root, [0, 1])).resolves.toBe("");
    expect(getOpeningFromFens).toHaveBeenCalledWith([parsed.root.fen, parsed.root.children[0].fen]);
});

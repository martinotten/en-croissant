import { beforeEach, describe, expect, it, vi } from "vitest";
import type { EngineOptions, GoMode } from "@/bindings";
import { INITIAL_FEN } from "chessops/fen";

const mocks = vi.hoisted(() => ({
    fetch: vi.fn<(url: string) => Promise<unknown>>(),
}));

vi.mock("@tauri-apps/plugin-http", () => ({ fetch: mocks.fetch }));

import { getBestMoves } from "../api";

const DEPTH: GoMode = { t: "Depth", c: 20 };
const AFTER_E4 = "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1";

// `api.ts` caches every position it has queried, so tests that need a cold
// cache load a fresh module instance instead of engineering unique fens.
async function coldGetBestMoves() {
    vi.resetModules();
    return (await import("../api")).getBestMoves;
}

function engineOptions(overrides: Partial<EngineOptions> = {}): EngineOptions {
    return { fen: INITIAL_FEN, moves: [], extraOptions: [], ...overrides } as EngineOptions;
}

function jsonResponse(body: unknown) {
    return { json: async () => body };
}

function move(score: number, uci = "e2e4", san = "e4") {
    return { uci, san, score, rank: 1, note: "" };
}

beforeEach(() => {
    mocks.fetch.mockReset();
});

describe("getBestMoves", () => {
    it("returns null for an illegal position", async () => {
        await expect(
            getBestMoves("tab", DEPTH, engineOptions({ fen: "nope" })),
        ).resolves.toBeNull();
    });

    it("returns null for an illegal move", async () => {
        await expect(
            getBestMoves("tab", DEPTH, engineOptions({ moves: ["zzzz"] })),
        ).resolves.toBeNull();
    });

    it("replays the moves and maps the query to best moves", async () => {
        const bestMoves = await coldGetBestMoves();
        mocks.fetch.mockResolvedValueOnce(
            jsonResponse({ status: "ok", moves: [move(35), move(-40, "d2d4", "d4")] }),
        );
        mocks.fetch.mockResolvedValueOnce(
            jsonResponse({ status: "ok", depth: 42, pv: ["e2e4"], pvSAN: ["e4"] }),
        );

        const result = await bestMoves("tab", DEPTH, engineOptions());

        expect(result).not.toBeNull();
        const [depth, moves] = result!;
        expect(depth).toBe(100);
        expect(moves).toEqual([
            {
                score: { value: { type: "cp", value: 35 }, wdl: null },
                nodes: 0,
                depth: 42,
                multipv: 1,
                nps: 0,
                sanMoves: ["e4"],
                uciMoves: ["e2e4"],
            },
        ]);
        expect(mocks.fetch.mock.calls[0][0]).toContain("action=queryall");
        expect(mocks.fetch.mock.calls[1][0]).toContain("action=querypv");
    });

    it("limits the lines to the MultiPV option and caches the position", async () => {
        const bestMoves = await coldGetBestMoves();
        mocks.fetch.mockResolvedValueOnce(
            jsonResponse({ status: "ok", moves: [move(10), move(20, "d2d4", "d4"), move(30)] }),
        );
        mocks.fetch.mockResolvedValueOnce(jsonResponse({ status: "nopv" }));

        const options = engineOptions({
            extraOptions: [{ name: "MultiPV", value: "2" }],
        } as Partial<EngineOptions>);

        const first = await bestMoves("tab", DEPTH, options);
        const cached = await bestMoves("tab", DEPTH, options);

        expect(first![1]).toHaveLength(2);
        // the pv of the best move replaces its own uci/san, the others keep theirs
        expect(first![1][0].uciMoves).toEqual(["e2e4"]);
        expect(first![1][1]).toMatchObject({ uciMoves: ["d2d4"], sanMoves: ["d4"] });
        expect(cached).toEqual(first);
        // one queryall + one querypv, the second call hits the cache
        expect(mocks.fetch).toHaveBeenCalledTimes(2);

        const [queryAll, queryPv] = mocks.fetch.mock.calls.map(([url]) => new URL(url));
        expect(queryAll.searchParams.get("action")).toBe("queryall");
        expect(queryAll.searchParams.get("json")).toBe("1");
        expect(queryAll.searchParams.get("board")).toBe(INITIAL_FEN);
        expect(queryPv.searchParams.get("action")).toBe("querypv");
        expect(queryPv.searchParams.get("json")).toBe("1");
        expect(queryPv.searchParams.get("stable")).toBe("1");
        expect(queryPv.searchParams.get("board")).toBe(INITIAL_FEN);
    });

    it("replays the game moves before querying the position", async () => {
        const bestMoves = await coldGetBestMoves();
        mocks.fetch.mockResolvedValueOnce(
            jsonResponse({ status: "ok", moves: [move(10, "d7d5", "d5")] }),
        );
        mocks.fetch.mockResolvedValueOnce(jsonResponse({ status: "nopv" }));

        const result = await bestMoves("tab", DEPTH, engineOptions({ moves: ["e2e4", "e7e5"] }));

        expect(result).not.toBeNull();
        expect(result![1]).toHaveLength(1);
        // the query runs on the position after both moves, not on the start
        const board = new URL(mocks.fetch.mock.calls[0][0]).searchParams.get("board");
        expect(board?.startsWith("rnbqkbnr/pppp1ppp/8/4p3")).toBe(true);
    });

    it("defaults to a single line when no MultiPV option is set", async () => {
        const bestMoves = await coldGetBestMoves();
        mocks.fetch.mockResolvedValueOnce(
            jsonResponse({ status: "ok", moves: [move(10), move(20, "d2d4", "d4")] }),
        );
        mocks.fetch.mockResolvedValueOnce(jsonResponse({ status: "nopv" }));

        const result = await bestMoves(
            "tab",
            DEPTH,
            engineOptions({ extraOptions: [{ name: "Hash", value: "9" }] as never }),
        );

        expect(result![1]).toHaveLength(1);
    });

    it("returns no moves when chessdb has no data for the position", async () => {
        const bestMoves = await coldGetBestMoves();
        mocks.fetch.mockResolvedValueOnce(jsonResponse({ status: "unknown" }));

        await expect(bestMoves("tab", DEPTH, engineOptions({ fen: AFTER_E4 }))).resolves.toEqual([
            100,
            [],
        ]);
    });
});

describe("eval conversion", () => {
    // every position below is white to move, so the sign is never flipped
    const positions = {
        start: INITIAL_FEN,
        e4e5: "rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2",
        d4d5: "rnbqkbnr/ppp1pppp/8/3p4/3P4/8/PPP1PPPP/RNBQKBNR w KQkq - 0 2",
        c4c5: "rnbqkbnr/pp1ppppp/8/2p5/2P5/8/PP1PPPP1/RNBQKBNR w KQkq - 0 2",
        nf3nf6: "rnbqkb1r/pppppppp/5n2/8/8/5N2/PPPPPPPP/RNBQKB1R w KQkq - 2 2",
        g3g6: "rnbqkbnr/pppppp1p/6p1/8/8/6P1/PPPPPP1P/RNBQKBNR w KQkq - 0 2",
        b3b6: "rnbqkbnr/p1pppppp/1p6/8/8/1P6/P1PPPPPP/RNBQKBNR w KQkq - 0 2",
    };

    async function scoreFor(score: number, fen: string) {
        const bestMoves = await coldGetBestMoves();
        mocks.fetch.mockResolvedValueOnce(jsonResponse({ status: "ok", moves: [move(score)] }));
        mocks.fetch.mockResolvedValueOnce(jsonResponse({ status: "nopv" }));
        const [, moves] = (await bestMoves("tab", DEPTH, engineOptions({ fen })))!;
        return moves[0].score.value;
    }

    it("keeps ordinary scores as centipawns", async () => {
        expect(await scoreFor(120, positions.start)).toEqual({ type: "cp", value: 120 });
    });

    it("converts winning tablebase scores to mate distance", async () => {
        expect(await scoreFor(29_500, positions.e4e5)).toEqual({ type: "mate", value: 250 });
    });

    it("converts losing tablebase scores to negative mate distance", async () => {
        expect(await scoreFor(-29_500, positions.d4d5)).toEqual({ type: "mate", value: -250 });
    });

    it("converts cursed wins to dtz", async () => {
        expect(await scoreFor(23_000, positions.c4c5)).toEqual({ type: "dtz", value: 2_000 });
    });

    it("converts blessed losses to negative dtz", async () => {
        expect(await scoreFor(-23_000, positions.nf3nf6)).toEqual({ type: "dtz", value: -2_000 });
    });

    it("converts scores just above the dtz threshold", async () => {
        expect(await scoreFor(17_000, positions.g3g6)).toEqual({ type: "dtz", value: 3_000 });
        expect(await scoreFor(-17_000, positions.b3b6)).toEqual({ type: "dtz", value: -3_000 });
    });

    it("negates the score when it is black to move", async () => {
        expect(await scoreFor(120, AFTER_E4)).toEqual({ type: "cp", value: -120 });
    });

    it("reads the principal variation of a black-to-move position", async () => {
        const bestMoves = await coldGetBestMoves();
        mocks.fetch.mockResolvedValueOnce(
            jsonResponse({ status: "ok", moves: [move(120, "d7d5", "d5")] }),
        );
        mocks.fetch.mockResolvedValueOnce(
            jsonResponse({ status: "ok", depth: 7, pv: ["d7d5"], pvSAN: ["d5"] }),
        );

        const [, moves] = (await bestMoves("tab", DEPTH, engineOptions({ fen: AFTER_E4 })))!;

        expect(moves).toEqual([
            {
                score: { value: { type: "cp", value: -120 }, wdl: null },
                nodes: 0,
                depth: 7,
                multipv: 1,
                nps: 0,
                sanMoves: ["d5"],
                uciMoves: ["d7d5"],
            },
        ]);
    });

    it("treats a score exactly at a threshold as the lower band", async () => {
        // Every threshold is a strict `>`, so a score equal to it falls through:
        // 250_00 -> the first dtz band, 200_00 -> the second, 150_00 -> centipawn.
        expect(await scoreFor(25_000, positions.start)).toEqual({ type: "dtz", value: 0 });
        expect(await scoreFor(20_000, positions.start)).toEqual({ type: "dtz", value: 0 });
        expect(await scoreFor(15_000, positions.start)).toEqual({ type: "cp", value: 15_000 });
    });

    it("rounds the mate distance with the +1 term", async () => {
        // 29_499 floors to 251 while 29_500 gives 250; only the +1 makes them differ.
        expect(await scoreFor(29_499, positions.start)).toEqual({ type: "mate", value: 251 });
    });
});

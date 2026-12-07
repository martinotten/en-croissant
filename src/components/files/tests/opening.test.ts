import { createEmptyCard, type Card } from "ts-fsrs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
    buildFromTree,
    formatReviewInterval,
    getCardForReview,
    getNextReviewTimes,
    getStats,
    type Position,
    syncDeck,
    updateCardPerformance,
} from "@/components/files/opening";
import { type PgnToken } from "@/domain/pgn/types";
import type { PracticeData } from "@/state/atoms/practice";
import { innerParsePgn } from "@/domain/pgn/parser";
import { INITIAL_FEN } from "chessops/fen";
import type { TreeNode } from "@/domain/tree/node";

const san = (value: string): PgnToken => ({ type: "San", value });

function treeOf(moves: string[]): TreeNode {
    const { root } = innerParsePgn(moves.map(san));
    return root;
}

function node(overrides: Partial<TreeNode> = {}): TreeNode {
    return {
        fen: INITIAL_FEN,
        move: null,
        san: null,
        children: [],
        score: null,
        depth: null,
        halfMoves: 0,
        shapes: [],
        annotations: [],
        comment: "",
        ...overrides,
    };
}

afterEach(() => {
    vi.restoreAllMocks();
});

function position(fen: string, answer: string, card: Partial<Card> = {}): Position {
    return { fen, answer, card: { ...createEmptyCard(new Date("2024-01-01")), ...card } };
}

describe("buildFromTree", () => {
    const tree = treeOf(["e4", "e5", "Nf3", "Nc6"]);

    it("collects the positions where white is to move", () => {
        const cards = buildFromTree(tree, "white", []);

        expect(cards.map((c) => c.answer)).toEqual(["Nf3"]);
        expect(cards[0].card.reps).toBe(0);
    });

    it("collects the positions where black is to move", () => {
        const cards = buildFromTree(tree, "black", []);

        expect(cards.map((c) => c.answer)).toEqual(["e5", "Nc6"]);
    });

    it("skips nodes before the start of the studied line", () => {
        expect(buildFromTree(tree, "white", [0, 0, 0])).toEqual([]);
        expect(buildFromTree(tree, "white", [])).toHaveLength(1);
    });

    it("skips leaf nodes", () => {
        const cards = buildFromTree(tree, "white", []);

        // the last node (Nc6) is a leaf with white to move; it must not become a card
        const leafFen = tree.children[0].children[0].children[0].children[0].fen;
        expect(cards.some((c) => c.fen === leafFen)).toBe(false);
        // and no card answers the leaf's move, which is a black move
        expect(cards.map((c) => c.answer)).toEqual(["Nf3"]);
    });

    it("skips children without san", () => {
        const child = node({ halfMoves: 1 });
        child.children.push(node({ halfMoves: 2 }));
        const root = node({ children: [child] });

        expect(buildFromTree(root, "white", [])).toEqual([]);
    });

    it("keeps a fen only once", () => {
        const child = node({ halfMoves: 1, san: "e4" });
        child.children.push(node({ halfMoves: 2, san: "e5" }));
        const root = node({ children: [child, { ...child, children: [...child.children] }] });

        expect(buildFromTree(root, "black", [])).toHaveLength(1);
    });
});

describe("getStats", () => {
    it("counts unseen, due and practiced cards", () => {
        const now = new Date();
        const past = new Date(now.getTime() - 60_000);
        const soon = new Date(now.getTime() + 60_000);
        const later = new Date(now.getTime() + 120_000);

        const stats = getStats([
            position("a", "e4"),
            position("b", "e4", { reps: 1, due: past }),
            position("c", "e4", { reps: 2, due: later }),
            position("d", "e4", { reps: 2, due: soon }),
        ]);

        expect(stats).toMatchObject({ unseen: 1, due: 1, practiced: 2, total: 4 });
        expect(stats.nextDue).toEqual(soon);
    });

    it("has no next due date without practiced cards", () => {
        expect(getStats([])).toMatchObject({ unseen: 0, nextDue: null, total: 0 });
    });
});

describe("getCardForReview", () => {
    const past = new Date(Date.now() - 60_000);
    const future = new Date(Date.now() + 60_000);

    it("returns the first due card", () => {
        const due = position("a", "e4", { reps: 1, due: past });
        expect(getCardForReview([position("b", "d4", { reps: 1, due: future }), due])).toEqual(due);
    });

    it("returns null without due cards", () => {
        expect(getCardForReview([position("b", "d4", { reps: 1, due: future })])).toBeNull();
    });

    it("returns a random card when asked to", () => {
        const positions = [position("a", "e4"), position("b", "d4")];
        vi.spyOn(Math, "random").mockReturnValue(0.9);

        expect(getCardForReview(positions, { random: true })).toEqual(positions[1]);
    });
});

describe("updateCardPerformance", () => {
    beforeEach(() => {
        vi.useFakeTimers();
        vi.setSystemTime(new Date("2024-01-01"));
    });

    afterEach(() => {
        vi.useRealTimers();
    });

    it("reschedules the card and logs the review", () => {
        const setPositions = vi.fn<React.Dispatch<React.SetStateAction<PracticeData>>>();
        const card = createEmptyCard(new Date("2024-01-01"));

        updateCardPerformance(setPositions, 0, card, 4);

        expect(setPositions).toHaveBeenCalledOnce();
        const update = setPositions.mock.calls[0][0] as (data: PracticeData) => PracticeData;
        const data: PracticeData = { positions: [position("a", "e4", card)], logs: [] };
        const result = update(data);

        expect(result.positions[0].card.reps).toBe(1);
        expect(result.logs[0]).toMatchObject({ fen: "a", rating: 4 });
    });
});

describe("syncDeck", () => {
    const tree = treeOf(["e4", "e5"]);
    const e4Fen = tree.children[0].fen;

    it("keeps the scheduling data of unchanged positions", () => {
        const existing = position(e4Fen, "d5", { reps: 3, due: new Date("2030-01-01") });

        const { positions, added, removed } = syncDeck([existing], tree, "black", []);

        expect(added).toBe(0);
        expect(removed).toBe(0);
        expect(positions[0].card.reps).toBe(3);
        expect(positions[0].answer).toBe("e5");
    });

    it("counts new and dropped positions", () => {
        const unknown = position("gone", "d4", { reps: 1 });

        const { positions, added, removed } = syncDeck([unknown], tree, "black", []);

        expect(added).toBe(1);
        expect(removed).toBe(1);
        expect(positions.map((p) => p.fen)).toEqual([e4Fen]);
    });
});

describe("getNextReviewTimes", () => {
    it("returns one due date per grade", () => {
        const card = createEmptyCard(new Date("2024-01-01"));
        const times = getNextReviewTimes(card);

        expect(Object.keys(times).map(Number).sort()).toEqual([1, 2, 3, 4]);
        expect(times[1]).toBeInstanceOf(Date);
        expect(times[1].getTime()).toBeLessThanOrEqual(times[4].getTime());
    });
});

describe("formatReviewInterval", () => {
    beforeEach(() => {
        vi.useFakeTimers();
        vi.setSystemTime(new Date("2024-01-01T12:00:00Z"));
    });

    afterEach(() => {
        vi.useRealTimers();
    });

    const inMs = (ms: number) => new Date(Date.now() + ms);

    it.each([
        [10_000, "< 1m"],
        [5 * 60_000, "5m"],
        [3 * 3_600_000, "3h"],
        [5 * 86_400_000, "5d"],
        [60 * 86_400_000, "2mo"],
    ])("formats %i ms as %s", (ms, expected) => {
        expect(formatReviewInterval(inMs(ms))).toBe(expected);
    });
});

import { Chess } from "chessops/chess";
import { parseFen } from "chessops/fen";
import { describe, expect, it } from "vitest";
import {
    backrankSparse,
    getGamePhases,
    majorsAndMinors,
    mixedness,
    mixednessRegionScore,
} from "../phase";

const START = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
const KNIGHTS_AND_BISHOPS = "rnb1kbnr/pppppppp/8/8/8/8/PPPPPPPP/RNB1KBNR w KQkq - 0 1";
const KINGS_ONLY = "8/8/8/4k3/8/8/8/4K3 w - - 0 1";
const KING_AND_PAWN = "8/5k2/8/8/8/8/4P3/4K3 w - - 0 1";
const OPEN_BACKRANK = "rnbqkbnr/pppppppp/8/8/3QK3/R5NR/PPPPPPPP/1NB2B2 w - - 0 1";
const MIXED_CENTRE = "3k4/8/1nbq1bnr/8/PpPpPpPp/1NBQKBNR/8/8 w - - 0 1";
const NAKED_CENTRE = "1nb1kbn1/pppppppp/8/8/8/8/PPPPPPPP/1NB1KBN1 w - - 0 1";
// exactly four pieces on each backrank — the < 4 boundary
const FOUR_PER_BACKRANK = "r1kbr3/8/8/8/8/8/8/R1KBR3 w - - 0 1";
// five white against three black on the backranks
const FIVE_VS_THREE_BACKRANK = "r1k1r3/8/8/8/8/8/8/R1KBR2N w - - 0 1";
// exactly ten majors and minors (the <= 10 boundary)
const TEN_PIECES = "rrnqbk2/8/8/8/8/8/8/RRNBQK2 w - - 0 1";
// exactly six majors and minors (the <= 6 boundary)
const SIX_PIECES = "rrn1k3/8/8/8/8/8/8/RRN1K3 w - - 0 1";
// full backranks, 25 majors and mixedness 165 — only mixedness can trigger
const MIXED_165 = "rnbqkbnr/8/1nbq1bnr/8/PpPpPpPp/1NBQKBNR/8/RNBQ1BN1 w - - 0 1";
// full backranks, 22 majors and mixedness exactly 150 (the > 150 boundary)
const MIXED_150 = "rnbqkbnr/8/2n2b2/2N2B2/2n2b2/2N2B2/ppPp4/RNBQKBNR w - - 0 1";

function board(fen: string): Chess {
    return Chess.fromSetup(parseFen(fen).unwrap()).unwrap();
}

describe("majorsAndMinors", () => {
    it("counts the queens, rooks, bishops and knights on both sides", () => {
        expect(majorsAndMinors(board(START))).toBe(14);
        expect(majorsAndMinors(board(KNIGHTS_AND_BISHOPS))).toBe(12);
        expect(majorsAndMinors(board(NAKED_CENTRE))).toBe(8);
        expect(majorsAndMinors(board(KINGS_ONLY))).toBe(0);
    });

    it("ignores pawns", () => {
        expect(majorsAndMinors(board(KING_AND_PAWN))).toBe(0);
    });
});

describe("backrankSparse", () => {
    it("is false while both backranks are fully occupied", () => {
        expect(backrankSparse(board(START))).toBe(false);
    });

    it("is true when white has fewer than four pieces on the first rank", () => {
        expect(backrankSparse(board(OPEN_BACKRANK))).toBe(true);
    });

    it("is true when black has fewer than four pieces on the last rank", () => {
        expect(backrankSparse(board(KINGS_ONLY))).toBe(true);
    });

    it("is false at exactly four pieces per backrank", () => {
        expect(backrankSparse(board(FOUR_PER_BACKRANK))).toBe(false);
    });

    it("is true when only one backrank is sparse", () => {
        expect(backrankSparse(board(FIVE_VS_THREE_BACKRANK))).toBe(true);
    });
});

describe("mixednessRegionScore", () => {
    it("scores nothing for empty regions", () => {
        expect(mixednessRegionScore(4, 0, 0)).toBe(0);
    });

    it("scores a lone white piece by how far it is from the eighth rank", () => {
        expect(mixednessRegionScore(0, 1, 0)).toBe(9);
        expect(mixednessRegionScore(4, 1, 0)).toBe(5);
        expect(mixednessRegionScore(7, 1, 0)).toBe(2);
    });

    it("scores two, three and four white pieces only away from the back ranks", () => {
        expect(mixednessRegionScore(2, 2, 0)).toBe(0);
        expect(mixednessRegionScore(3, 2, 0)).toBe(3);
        expect(mixednessRegionScore(6, 2, 0)).toBe(6);
        expect(mixednessRegionScore(1, 3, 0)).toBe(0);
        expect(mixednessRegionScore(4, 3, 0)).toBe(6);
        expect(mixednessRegionScore(1, 4, 0)).toBe(0);
        expect(mixednessRegionScore(4, 4, 0)).toBe(6);
    });

    it("scores a lone black piece by how far it is from the first rank", () => {
        expect(mixednessRegionScore(0, 0, 1)).toBe(1);
        expect(mixednessRegionScore(6, 0, 1)).toBe(7);
    });

    it("scores one white and one black piece by their distance from the edge", () => {
        expect(mixednessRegionScore(0, 1, 1)).toBe(9);
        expect(mixednessRegionScore(4, 1, 1)).toBe(5);
        expect(mixednessRegionScore(7, 1, 1)).toBe(8);
    });

    it("scores two white pieces against one black piece", () => {
        expect(mixednessRegionScore(1, 2, 1)).toBe(4);
        expect(mixednessRegionScore(5, 2, 1)).toBe(8);
    });

    it("scores three white pieces against one black piece", () => {
        expect(mixednessRegionScore(1, 3, 1)).toBe(5);
        expect(mixednessRegionScore(5, 3, 1)).toBe(9);
    });

    it("scores black pieces against an empty white half of the region", () => {
        expect(mixednessRegionScore(0, 0, 2)).toBe(8);
        expect(mixednessRegionScore(5, 0, 2)).toBe(3);
        expect(mixednessRegionScore(6, 0, 2)).toBe(0);
        expect(mixednessRegionScore(0, 0, 3)).toBe(10);
        expect(mixednessRegionScore(6, 0, 3)).toBe(4);
        expect(mixednessRegionScore(7, 0, 3)).toBe(0);
        expect(mixednessRegionScore(0, 0, 4)).toBe(10);
        expect(mixednessRegionScore(6, 0, 4)).toBe(4);
        expect(mixednessRegionScore(7, 0, 4)).toBe(0);
    });

    it("scores one white piece against two or three black pieces", () => {
        expect(mixednessRegionScore(0, 1, 2)).toBe(11);
        expect(mixednessRegionScore(3, 1, 2)).toBe(8);
        expect(mixednessRegionScore(0, 1, 3)).toBe(12);
        expect(mixednessRegionScore(3, 1, 3)).toBe(9);
    });

    it("scores two white against two black pieces flat", () => {
        expect(mixednessRegionScore(1, 2, 2)).toBe(7);
        expect(mixednessRegionScore(6, 2, 2)).toBe(7);
    });

    it("falls back to zero for unclassified mixes", () => {
        expect(mixednessRegionScore(4, 5, 0)).toBe(0);
        expect(mixednessRegionScore(4, 2, 3)).toBe(0);
        expect(mixednessRegionScore(4, 4, 4)).toBe(0);
    });

    it("keeps the region guards strict enough to reach later branches", () => {
        // each of these would be swallowed by an earlier guard if the
        // white/black counts were relaxed to <= or the && to ||
        expect(mixednessRegionScore(4, 4, 1)).toBe(0);
        expect(mixednessRegionScore(4, 3, 2)).toBe(0);
        expect(mixednessRegionScore(4, 0, 5)).toBe(0);
        expect(mixednessRegionScore(4, 1, 4)).toBe(0);
    });
});

describe("mixedness", () => {
    it("is zero for the starting position", () => {
        expect(mixedness(board(START))).toBe(0);
    });

    it("grows when both colours share central regions", () => {
        expect(mixedness(board(MIXED_CENTRE))).toBeGreaterThan(150);
    });
});

describe("getGamePhases", () => {
    it("returns no phases for an empty game", () => {
        expect(getGamePhases([])).toEqual({ middlegamePly: null, endgamePly: null });
    });

    it("leaves a full-material opening without phases", () => {
        const boards = [board(START), board(START), board(START)];
        expect(getGamePhases(boards)).toEqual({ middlegamePly: null, endgamePly: null });
    });

    it("marks the first board with ten or fewer majors and minors as the middlegame", () => {
        const boards = [board(START), board(START), board(NAKED_CENTRE), board(KINGS_ONLY)];
        expect(getGamePhases(boards).middlegamePly).toBe(2);
    });

    it("marks the first board with six or fewer majors and minors as the endgame", () => {
        const boards = [board(START), board(NAKED_CENTRE), board(NAKED_CENTRE), board(KINGS_ONLY)];
        expect(getGamePhases(boards)).toEqual({ middlegamePly: 1, endgamePly: 3 });
    });

    it("marks an already sparse board as both middlegame and endgame", () => {
        const boards = [board(START), board(KING_AND_PAWN)];
        expect(getGamePhases(boards)).toEqual({ middlegamePly: 1, endgamePly: 1 });
    });

    it("does not look for the endgame before the middlegame started", () => {
        const boards = [board(KING_AND_PAWN), board(KING_AND_PAWN)];
        expect(getGamePhases(boards)).toEqual({ middlegamePly: 0, endgamePly: 0 });
    });

    it("detects a middlegame from a sparse backrank or a mixed position", () => {
        expect(getGamePhases([board(START), board(OPEN_BACKRANK)]).middlegamePly).toBe(1);
        expect(getGamePhases([board(START), board(MIXED_CENTRE)]).middlegamePly).toBe(1);
    });

    it("marks a board with exactly ten majors and minors as the middlegame", () => {
        expect(getGamePhases([board(START), board(TEN_PIECES)]).middlegamePly).toBe(1);
    });

    it("marks a board with exactly six majors and minors as the endgame", () => {
        expect(getGamePhases([board(START), board(SIX_PIECES)])).toEqual({
            middlegamePly: 1,
            endgamePly: 1,
        });
    });

    it("detects a middlegame from mixedness alone", () => {
        expect(getGamePhases([board(MIXED_165)]).middlegamePly).toBe(0);
    });

    it("does not treat a mixedness of exactly 150 as a middlegame", () => {
        expect(getGamePhases([board(MIXED_150)]).middlegamePly).toBeNull();
    });
});

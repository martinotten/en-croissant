import type { Annotation } from "../../src/domain/annotation/annotation.ts";
import type { Outcome } from "../../src/domain/game/headers.ts";
import type { BoardShape } from "../../src/domain/tree/shape.ts";

export type EditOperation =
    | { op: "goToMove"; path: number[] }
    | {
          op: "makeMove";
          path: number[];
          san: string;
          mainline?: boolean;
          clockMs?: number;
      }
    | { op: "deleteMove"; path: number[] }
    | { op: "promoteVariation"; path: number[] }
    | { op: "setAnnotation"; path: number[]; annotation: Annotation }
    | { op: "setComment"; path: number[]; comment: string }
    | { op: "replaceShapes"; path: number[]; shapes: BoardShape[] }
    | { op: "clearShapes"; path: number[] }
    | { op: "setResult"; result: Outcome }
    | { op: "setFen"; fen: string };

export interface FixtureEditScenario {
    description: string;
    operations: EditOperation[];
}

export interface PgnFixtureDefinition {
    id: string;
    description: string;
    categories: string[];
    pgn: string;
    initialFen?: string;
    edits?: FixtureEditScenario;
}

const CASTLING_FEN = "r3k2r/pppp1ppp/8/8/8/8/PPPP1PPP/R3K2R w KQkq - 0 1";
const PROMOTION_FEN = "8/PP6/7k/8/8/8/6pp/4K3 w - - 0 1";
const BLACK_TO_MOVE_FEN = "rnbqkbnr/pppp1ppp/8/4p3/4P3/5N2/PPPP1PPP/RNBQKB1R b KQkq - 1 3";

export const PGN_FIXTURES: PgnFixtureDefinition[] = [
    {
        id: "mainline-basic",
        description:
            "Ordinary main line with roster/rating/time-control/custom headers; edit adds a variation and annotations.",
        categories: ["mainline", "headers", "metadata", "edits"],
        pgn: `[Event "Baseline"]
[Site "Test"]
[Date "2024.01.02"]
[Round "1"]
[White "Alice"]
[Black "Bob"]
[Result "1-0"]
[WhiteElo "1800"]
[BlackElo "+1501"]
[TimeControl "600+5"]
[Variant "Standard"]
[CustomTag "kept"]

1. e4 e5 2. Nf3 Nc6 3. Bb5 a6 1-0`,
        edits: {
            description:
                "Add a Petrov variation (2... Nf6 3. Nc3), annotate/comment Nf6, add an arrow, and select Nc3.",
            operations: [
                { op: "makeMove", path: [0, 0, 0], san: "Nf6" },
                { op: "makeMove", path: [0, 0, 0, 1], san: "Nc3" },
                { op: "setAnnotation", path: [0, 0, 0, 1], annotation: "!!" },
                { op: "setComment", path: [0, 0, 0, 1], comment: "Berlin style" },
                {
                    op: "replaceShapes",
                    path: [0, 0, 0, 1],
                    shapes: [{ orig: "f8", dest: "c5", brush: "red" }],
                },
                { op: "goToMove", path: [0, 0, 0, 1, 0] },
            ],
        },
    },
    {
        id: "nested-variations",
        description:
            "Nested variations, variation starting comments, and a main line that continues after closing a variation.",
        categories: ["variations", "nested", "comments", "starting-comments"],
        pgn: `[Event "Nested"]
[White "White"]
[Black "Black"]
[Result "*"]

1. e4 e5 ({theory} 1... c5 2. Nf3 ({alt} 2. d4 cxd4 3. Qxd4) 2... d6) 2. Nf3 Nc6 *`,
    },
    {
        id: "comments-nags-arrows",
        description:
            "Root and move comments, glyph NAGs, an unknown NAG, evaluations with depth, clocks/elapsed time, circles and colored arrows.",
        categories: ["comments", "nags", "annotations", "arrows", "shapes", "metadata", "position"],
        pgn: `[Event "Annotated"]
[White "White"]
[Black "Black"]
[Result "*"]

{root note [%eval +0.12,10] [%clk 0:05:00]} 1. e4 $1 {strong move} e5 $2 $99 (1... c5 $3 $18 {Sicilian} 2. Nf3) 2. Nf3 {[%eval +0.35,18] [%clk 0:03:00] [%emt 0:00:05] [%csl Ra1,Gb2] [%cal Rh1h8,Gd2d4] [%cal Yc1g5] plan} *`,
        edits: {
            description:
                "Replace a basic annotation within its group, add an advantage annotation, edit a comment, clear shapes and update result.",
            operations: [
                { op: "setAnnotation", path: [0], annotation: "!" },
                { op: "setAnnotation", path: [0], annotation: "!!" },
                { op: "setAnnotation", path: [0], annotation: "+-" },
                { op: "setAnnotation", path: [0, 0], annotation: "?" },
                { op: "setAnnotation", path: [0, 0], annotation: "??" },
                { op: "setComment", path: [0], comment: "edited comment" },
                { op: "clearShapes", path: [0, 0, 0] },
                { op: "setResult", result: "1/2-1/2" },
                { op: "goToMove", path: [0, 0] },
            ],
        },
    },
    {
        id: "castling-and-custom-fen",
        description:
            "Custom starting FEN with kingside and queenside castling in main line and variation, preserving the FEN metadata.",
        categories: ["custom-fen", "castling", "variations", "metadata"],
        pgn: `[Event "Castling"]
[White "White"]
[Black "Black"]
[Result "*"]
[FEN "${CASTLING_FEN}"]

1. O-O (1. O-O-O O-O-O) O-O *`,
    },
    {
        id: "promotions",
        description:
            "Custom FEN with promotion choices (queen, rook, knight, bishop) for both sides, including a nested promotion variation.",
        categories: ["custom-fen", "promotions", "variations", "metadata"],
        pgn: `[Event "Promotions"]
[White "White"]
[Black "Black"]
[Result "*"]
[FEN "${PROMOTION_FEN}"]

1. a8=Q (1. a8=R g1=N 2. b8=N h1=B) g1=N 2. b8=Q h1=R *`,
    },
    {
        id: "edits-castling",
        description:
            "Create kingside and queenside castling moves through the edit layer from a custom FEN.",
        categories: ["edits", "castling", "custom-fen"],
        pgn: `[Event "Edit Castling"]
[White "White"]
[Black "Black"]
[Result "*"]
[FEN "${CASTLING_FEN}"]

*`,
        edits: {
            description:
                "Play O-O-O for both sides, then add Kb1 after the queenside castling position.",
            operations: [
                { op: "makeMove", path: [], san: "O-O-O" },
                { op: "makeMove", path: [0], san: "O-O-O" },
                { op: "makeMove", path: [0, 0], san: "Kb1" },
            ],
        },
    },
    {
        id: "edits-promotions",
        description:
            "Create knight, queen and rook promotions through the edit layer from a custom FEN.",
        categories: ["edits", "promotions", "custom-fen"],
        pgn: `[Event "Edit Promotions"]
[White "White"]
[Black "Black"]
[Result "*"]
[FEN "${PROMOTION_FEN}"]

*`,
        edits: {
            description: "Promote to knight, knight, queen and rook through SAN edit moves.",
            operations: [
                { op: "makeMove", path: [], san: "a8=N" },
                { op: "makeMove", path: [0], san: "g1=N" },
                { op: "makeMove", path: [0, 0], san: "b8=Q" },
                { op: "makeMove", path: [0, 0, 0], san: "h1=R" },
            ],
        },
    },
    {
        id: "custom-fen-black-to-move",
        description:
            "Custom starting FEN where black moves first on move 3; verifies halfMoves, positions and 3... move numbering.",
        categories: ["custom-fen", "metadata", "move-numbering"],
        pgn: `[Event "Black To Move"]
[White "White"]
[Black "Black"]
[Result "*"]
[FEN "${BLACK_TO_MOVE_FEN}"]

3... Nc6 4. Bb5 a6 *`,
    },
    {
        id: "malformed-metadata",
        description:
            "Malformed header values normalize to parser defaults (invalid result/orientation, out-of-range and non-numeric ratings).",
        categories: ["malformed", "headers", "metadata"],
        pgn: `[Event "Bad Metadata"]
[Result "draw"]
[Orientation "sideways"]
[WhiteElo "abc"]
[BlackElo "32768"]
[Start "null"]

1. e4 *`,
    },
    {
        id: "malformed-invalid-fen",
        description:
            "Unparseable FEN header is preserved in headers/root, but all moves are skipped because no position can be built.",
        categories: ["malformed", "custom-fen", "metadata"],
        pgn: `[Event "Bad FEN"]
[White "White"]
[Black "Black"]
[Result "*"]
[FEN "not-a-fen"]

1. e4 *`,
    },
    {
        id: "malformed-illegal-moves",
        description:
            "Syntactically valid SAN tokens that are illegal in the position are skipped while later legal moves continue from the last valid node.",
        categories: ["malformed", "mainline"],
        pgn: `[Event "Illegal Moves"]
[White "White"]
[Black "Black"]
[Result "*"]

1. e4 e5 2. Ke3 Nc6 3. Nf3 *`,
    },
    {
        id: "malformed-empty-game",
        description:
            "Header-only PGN with no movetext or result token: empty tree, default result and empty position.",
        categories: ["malformed", "empty"],
        pgn: `[Event "No Moves"]`,
    },
    {
        id: "edits-delete-promote-fen",
        description:
            "Promote a variation, delete moves, edit comments/annotations, and extend the promoted line.",
        categories: ["edits", "variations", "delete", "promote", "custom-fen"],
        pgn: `[Event "Edits"]
[White "White"]
[Black "Black"]
[Result "*"]

1. e4 (1. d4 d5) e5 *`,
        edits: {
            description:
                "Promote the d4 variation, delete the old main line, then delete and extend d4.",
            operations: [
                { op: "promoteVariation", path: [1] },
                { op: "deleteMove", path: [1] },
                { op: "setAnnotation", path: [0], annotation: "!" },
                { op: "setComment", path: [0], comment: "queen's pawn" },
                { op: "goToMove", path: [0, 0] },
                { op: "deleteMove", path: [0, 0] },
                { op: "makeMove", path: [0], san: "Nf6" },
                { op: "setAnnotation", path: [0, 0], annotation: "!?" },
            ],
        },
    },
    {
        id: "edits-set-fen",
        description: "Reset the root to a custom FEN, add a move, and comment the root.",
        categories: ["edits", "custom-fen", "comments"],
        pgn: `[Event "Set FEN"]
[White "White"]
[Black "Black"]
[Result "*"]

1. e4 *`,
        edits: {
            description: "Replace the root from a FEN and continue editing from that position.",
            operations: [
                { op: "setFen", fen: "8/8/8/8/8/8/4K3/7k w - - 0 1" },
                { op: "makeMove", path: [], san: "Kf2" },
                { op: "setComment", path: [], comment: "new root" },
            ],
        },
    },
];

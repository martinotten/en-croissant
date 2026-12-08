import { INITIAL_FEN } from "chessops/fen";
import { CommandError } from "@/application/errors";
import { parsePgnTokens } from "@/domain/pgn/parser";
import { tauriPgnLexer } from "@/adapters/tauri/pgnLexer";
import { ANNOTATION_INFO } from "@/presentation/annotation";
import { formatScore } from "@/domain/score/format";
import type { GameHeaders } from "@/domain/game/headers";
import type { TreeNode, TreeState } from "@/domain/tree/node";
import { unwrap } from "./unwrap";

// copied from chessops
export const makeClk = (seconds: number): string => {
    let s = Math.max(0, seconds);
    const hours = Math.floor(s / 3600);
    const minutes = Math.floor((s % 3600) / 60);
    s = (s % 3600) % 60;
    return `${hours}:${minutes.toString().padStart(2, "0")}:${s.toLocaleString("en", {
        minimumIntegerDigits: 2,
        maximumFractionDigits: 3,
    })}`;
};

export function getMoveText(
    tree: TreeNode,
    opt: {
        glyphs: boolean;
        comments: boolean;
        extraMarkups: boolean;
        isFirst?: boolean;
    },
): string {
    const isBlack = tree.halfMoves % 2 === 0;
    const moveNumber = Math.ceil(tree.halfMoves / 2);
    let moveText = opt.comments
        ? (tree.startingComments ?? []).map((comment) => `{${comment}} `).join("")
        : "";

    if (tree.san) {
        if (isBlack) {
            if (opt.isFirst) {
                moveText += `${moveNumber}... `;
            }
        } else {
            moveText += `${moveNumber}. `;
        }
        moveText += tree.san;
        if (opt.glyphs) {
            for (const annotation of tree.annotations) {
                if (annotation === "") continue;
                // Numeric glyphs remain unambiguous when a move has several.
                moveText += ` $${ANNOTATION_INFO[annotation].nag}`;
            }
        }
        if (opt.glyphs) {
            for (const nag of tree.unknownNags ?? []) moveText += ` $${nag}`;
        }
        moveText += " ";
    }

    if (opt.comments || opt.extraMarkups) {
        let content = "{";

        if (opt.extraMarkups) {
            if (tree.score !== null) {
                if (tree.score.value.type === "cp") {
                    content += `[%eval ${formatScore(tree.score.value)}${tree.depth !== null ? `,${tree.depth}` : ""}] `;
                } else {
                    content += `[%eval #${tree.score.value.value}${tree.depth !== null ? `,${tree.depth}` : ""}] `;
                }
            }
            if (tree.elapsedTime !== undefined) {
                content += `[%emt ${makeClk(tree.elapsedTime)}] `;
            }
            if (tree.clock !== undefined) {
                content += `[%clk ${makeClk(tree.clock)}] `;
            }
        }

        if (opt.extraMarkups && tree.shapes.length > 0) {
            const squares = tree.shapes.filter((shape) => shape.dest === undefined);
            const arrows = tree.shapes.filter((shape) => shape.dest !== undefined);

            if (squares.length > 0) {
                content += `[%csl ${squares
                    .map((shape) => {
                        return shape.brush![0].toUpperCase() + shape.orig;
                    })
                    .join(",")}]`;
            }
            if (arrows.length > 0) {
                content += `[%cal ${arrows
                    .map((shape) => {
                        return shape.brush![0].toUpperCase() + shape.orig + shape.dest;
                    })
                    .join(",")}]`;
            }
        }

        if (opt.comments && tree.comment !== "") {
            content += tree.comment;
        }
        content += "} ";

        if (content !== "{} ") {
            moveText += content;
        }
    }
    return moveText;
}

/** Highest rating representable by the database `SMALLINT` rating columns. */
const MAX_RATING = 32767;

function formatRatingTag(rating: number): string {
    return Number.isInteger(rating) && rating > 0 && rating <= MAX_RATING ? `${rating}` : "-";
}

export function headersToPGN(game: GameHeaders): string {
    const tags: Record<string, string> = {
        ...Object.fromEntries(
            Object.entries(game.other ?? {}).filter(
                (entry): entry is [string, string] => entry[1] !== undefined,
            ),
        ),
        Event: game.event || "?",
        Site: game.site || "?",
        Date: game.date || "????.??.??",
        Round: game.round || "?",
        White: game.white || "?",
        Black: game.black || "?",
        Result: game.result,
    };
    if (game.time) tags.UTCTime = game.time;
    if (game.white_elo != null) tags.WhiteElo = formatRatingTag(game.white_elo);
    if (game.black_elo != null) tags.BlackElo = formatRatingTag(game.black_elo);
    if (game.start?.length) tags.Start = JSON.stringify(game.start);
    if (game.orientation) tags.Orientation = game.orientation;
    if (game.time_control) tags.TimeControl = game.time_control;
    if (game.white_time_control) tags.WhiteTimeControl = game.white_time_control;
    if (game.black_time_control) tags.BlackTimeControl = game.black_time_control;
    if (game.eco) tags.ECO = game.eco;
    if (game.variant) tags.Variant = game.variant;
    const roster = ["Event", "Site", "Date", "Round", "White", "Black", "Result"];
    const order = [...roster, ...Object.keys(tags).filter((key) => !roster.includes(key))];
    return order
        .map((key) => {
            const value = tags[key].replaceAll("\\", "\\\\").replaceAll('"', '\\"');
            return `[${key} "${value}"]\n`;
        })
        .join("");
}

export function defaultPGN() {
    return `[Event "?"]\n[Site "?"]\n[Date "????.??.??"]\n[Round "?"]\n[White "?"]\n[Black "?"]\n[Result "*"]\n\n*`;
}

export function getPGN(
    tree: TreeNode,
    {
        headers,
        glyphs,
        comments,
        variations,
        extraMarkups,
        root = true,
        path = null,
    }: {
        headers: GameHeaders | null;
        glyphs: boolean;
        comments: boolean;
        variations: boolean;
        extraMarkups: boolean;
        root?: boolean;
        path?: number[] | null;
    },
): string {
    if (path && path.length === 0) {
        return "";
    }
    let pgn = "";
    if (headers) {
        pgn += headersToPGN(headers);
    }
    if (root && tree.fen !== INITIAL_FEN) {
        pgn += '[SetUp "1"]\n';
        pgn += `[FEN "${tree.fen}"]\n`;
    }
    pgn += "\n";
    if (root && tree.comment !== null) {
        pgn += `${getMoveText(tree, {
            glyphs,
            comments,
            extraMarkups,
        })}`;
    }
    const variationsPGN = variations
        ? tree.children.slice(1).map(
              (variation) =>
                  `${getMoveText(variation, {
                      glyphs,
                      comments,
                      extraMarkups,
                      isFirst: true,
                  })} ${getPGN(variation, {
                      headers: null,
                      glyphs,
                      comments,
                      variations,
                      extraMarkups,
                      root: false,
                      path: null,
                  })}`,
          )
        : [];
    if (tree.children.length > 0) {
        const child = tree.children[path ? path[0] : 0];
        pgn += getMoveText(child, {
            glyphs: glyphs,
            comments,
            extraMarkups,
            isFirst: root,
        });
    }
    if (!path) {
        for (const variation of variationsPGN) {
            pgn += ` (${variation}) `;
        }
    }

    if (tree.children.length > 0) {
        pgn += getPGN(tree.children[path ? path[0] : 0], {
            headers: null,
            glyphs,
            comments,
            variations,
            extraMarkups,
            root: false,
            path: path ? path.slice(1) : null,
        });
    }
    if (root && headers) {
        pgn += ` ${headers.result}`;
    }
    return pgn.trim();
}

export async function parsePGN(pgn: string, initialFen?: string): Promise<TreeState> {
    try {
        return parsePgnTokens(await tauriPgnLexer.lex(pgn), initialFen);
    } catch (cause) {
        if (cause instanceof CommandError) {
            return unwrap({ status: "error", error: cause.rawMessage });
        }
        throw cause;
    }
}

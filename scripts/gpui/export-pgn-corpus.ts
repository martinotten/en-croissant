/**
 * Writes games together with the tree React's parser builds from them, one JSON
 * array per line. `crates/ec-domain/tests/corpus.rs` parses the same text with
 * the native parser and compares every node.
 *
 *   tsx scripts/gpui/export-pgn-corpus.ts                      committed corpus
 *   tsx scripts/gpui/export-pgn-corpus.ts --games 20000 --seed 1 --out big.jsonl
 *   tsx scripts/gpui/export-pgn-corpus.ts --pgn my-games.pgn --out mine.jsonl
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { ANNOTATION_NAGS } from "../../src/domain/pgn/nag.ts";
import { parsePgnTokens } from "../../src/domain/pgn/parser.ts";
import type { PgnToken } from "../../src/domain/pgn/types.ts";
import type { TreeNode } from "../../src/domain/tree/node.ts";
import { generateGames, splitGames } from "./pgn-corpus-games.ts";
import { lexPgnForFixtures } from "./pgn-lexer.ts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const COMMITTED = resolve(REPO_ROOT, "tests/gpui/fixtures/pgn/corpus.jsonl");

type ExpectedNode = [
    san: string,
    fen: string,
    nags: number[],
    comment: string,
    startingComments: string[],
    childCount: number,
];

/** 32-bit FNV-1a, enough to compare positions without storing every FEN. */
function hash(text: string): string {
    let value = 0x811c9dc5;
    for (const byte of new TextEncoder().encode(text)) {
        value = Math.imul(value ^ byte, 0x01000193) >>> 0;
    }
    return value.toString(16);
}

/** Nodes in reading order; a nested array would be as deep as the game is long. */
function expectedNodes(node: TreeNode): ExpectedNode[] {
    return [expectedNode(node), ...node.children.flatMap(expectedNodes)];
}

function expectedNode(node: TreeNode): ExpectedNode {
    const nags = [
        ...node.annotations.map((annotation) => ANNOTATION_NAGS[annotation]),
        ...(node.unknownNags ?? []),
    ].sort((a, b) => a - b);
    return [
        node.san ?? "",
        hash(node.fen),
        nags,
        node.comment.replace(/\s+/g, " ").trim(),
        (node.startingComments ?? []).map((comment) => comment.trim()),
        node.children.length,
    ];
}

interface Hoisted {
    tokens: PgnToken[];
    alternatives: PgnToken[];
}

/**
 * React keeps only the first move of a variation, so it loses the inner line of
 * `(1... c5 (1... e6))`. Writing it as `(1... c5) (1... e6)` means the same and
 * lets React build the complete tree. `rest` is consumed up to the closing
 * parenthesis of the current line.
 */
function hoistAlternatives(rest: PgnToken[], inVariation: boolean): Hoisted {
    const tokens: PgnToken[] = [];
    const alternatives: PgnToken[] = [];
    let moves = 0;
    for (let token = rest.shift(); token; token = rest.shift()) {
        if (token.type === "ParenClose") break;
        if (token.type === "San") moves++;
        if (token.type !== "ParenOpen") {
            tokens.push(token);
            continue;
        }
        const inner = hoistAlternatives(rest, true);
        const target = inVariation && moves === 1 ? alternatives : tokens;
        target.push(token, ...inner.tokens, { type: "ParenClose" }, ...inner.alternatives);
    }
    return { tokens, alternatives };
}

/**
 * React skips moves it cannot play. The native parser refuses such games, so
 * they carry `null` instead of React's partial tree.
 */
function corpusLine(pgn: string): string {
    const { tokens } = hoistAlternatives(lexPgnForFixtures(pgn), false);
    const { root } = parsePgnTokens(tokens);
    const nodes = expectedNodes(root);
    // The root is not a move.
    const complete = tokens.filter((token) => token.type === "San").length === nodes.length - 1;
    return JSON.stringify([pgn, complete ? nodes : null]);
}

function main() {
    const { values } = parseArgs({
        options: {
            games: { type: "string", default: "250" },
            seed: { type: "string", default: "20261222" },
            pgn: { type: "string", multiple: true },
            out: { type: "string", default: COMMITTED },
        },
    });
    const games = values.pgn
        ? values.pgn.flatMap((path) => splitGames(readFileSync(path, "utf8")))
        : generateGames(Number(values.games), Number(values.seed), REPO_ROOT);
    writeFileSync(values.out, `${games.map(corpusLine).join("\n")}\n`, "utf8");
    console.log(`Wrote ${games.length} games to ${values.out}`);
}

main();

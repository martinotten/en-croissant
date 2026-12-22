import type { PgnToken } from "../../src/domain/pgn/types.ts";

/**
 * Deterministic PGN tokenizer for phase 0 fixtures.
 *
 * The shipping app gets tokens from the Rust command `lex_pgn` (pgn-reader).
 * The exporter runs under plain Node/tsx, so this module mirrors the token
 * stream that `src-tauri/src/lexer.rs` emits for the fixtures and the generated
 * corpus: headers, comments, parentheses, SAN tokens, NAGs and outcomes. Two
 * differences are deliberate: `;` comments are kept (the native app keeps them,
 * pgn-reader skips them) and unknown tokens are ignored. It is an exporter dependency only; Rust parity is asserted against
 * the parsed tree/metadata/PGN contracts, not against this tokenizer.
 */
export function lexPgnForFixtures(pgn: string): PgnToken[] {
    const tokens: PgnToken[] = [];
    let i = 0;
    const n = pgn.length;

    while (i < n) {
        const c = pgn[i];

        if (/\s/.test(c)) {
            i++;
            continue;
        }

        if (c === ";") {
            // Semicolon comment runs to end of line.
            const start = i + 1;
            while (i < n && pgn[i] !== "\n" && pgn[i] !== "\r") i++;
            tokens.push({ type: "Comment", value: pgn.slice(start, i) });
            continue;
        }

        if (c === "[") {
            const header = /\[\s*([^\s"\]]+)\s*"((?:[^"\\]|\\.)*)"\s*\]/y;
            header.lastIndex = i;
            const match = header.exec(pgn);
            if (match) {
                tokens.push({
                    type: "Header",
                    value: {
                        tag: match[1],
                        value: match[2].replace(/\\(.)/g, "$1"),
                    },
                });
                i = header.lastIndex;
            } else {
                i++;
            }
            continue;
        }

        if (c === "{") {
            // Brace comments do not nest: the first closing brace ends them.
            const close = pgn.indexOf("}", i);
            const end = close === -1 ? n : close;
            tokens.push({ type: "Comment", value: pgn.slice(i + 1, end) });
            i = end + 1;
            continue;
        }

        if (c === "(") {
            tokens.push({ type: "ParenOpen" });
            i++;
            continue;
        }

        if (c === ")") {
            tokens.push({ type: "ParenClose" });
            i++;
            continue;
        }

        let j = i;
        while (j < n && !/[\s(){}[\];]/.test(pgn[j])) j++;
        if (j === i) {
            i++;
            continue;
        }

        const token = pgn.slice(i, j);
        i = j;

        tokens.push(...lexWord(token));
    }

    return tokens;
}

const SUFFIX_NAGS: Record<string, string> = {
    "!": "$1",
    "?": "$2",
    "!!": "$3",
    "??": "$4",
    "!?": "$5",
    "?!": "$6",
};

/** Tokens of one word such as `12.Nf3!?$14`, `1...`, `0-1` or `$3`. */
function lexWord(word: string): PgnToken[] {
    if (/^(1-0|0-1|1\/2-1\/2|\*)$/.test(word)) return [{ type: "Outcome", value: word }];
    const match = /^(?:\d+\.*(?=[A-Za-z$]|$))?([A-Za-z0][^!?$]*)?([!?]{1,2})?((?:\$\d+)*)$/.exec(
        word,
    );
    if (!match) return [];
    const [, san, suffix, nags] = match;
    const tokens: PgnToken[] = [];
    if (san) tokens.push({ type: "San", value: san });
    if (suffix) tokens.push({ type: "Nag", value: SUFFIX_NAGS[suffix] });
    for (const nag of nags.match(/\$\d+/g) ?? []) tokens.push({ type: "Nag", value: nag });
    return tokens;
}

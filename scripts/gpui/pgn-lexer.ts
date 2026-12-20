import type { PgnToken } from "../../src/domain/pgn/types.ts";

/**
 * Deterministic PGN tokenizer for phase 0 fixtures.
 *
 * The shipping app gets tokens from the Rust command `lex_pgn` (pgn-reader).
 * The exporter runs under plain Node/tsx, so this module mirrors the token
 * stream that `src-tauri/src/lexer.rs` emits for the curated, valid PGN subset
 * used by the fixtures: headers, comments, parentheses, SAN tokens, NAGs and
 * outcomes. It is an exporter dependency only; Rust parity is asserted against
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
            let depth = 1;
            let j = i + 1;
            while (j < n && depth > 0) {
                if (pgn[j] === "{") depth++;
                else if (pgn[j] === "}") depth--;
                j++;
            }
            tokens.push({ type: "Comment", value: pgn.slice(i + 1, Math.max(i + 1, j - 1)) });
            i = j;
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
        while (j < n && !/[\s(){}[\]]/.test(pgn[j])) j++;
        if (j === i) {
            i++;
            continue;
        }

        const token = pgn.slice(i, j);
        i = j;

        if (/^(1-0|0-1|1\/2-1\/2|\*)$/.test(token)) {
            tokens.push({ type: "Outcome", value: token });
        } else if (/^\d+\.{1,3}$/.test(token)) {
            // Move number ('1.', '1...') is not part of the domain token stream.
        } else if (/^\$\d+$/.test(token)) {
            tokens.push({ type: "Nag", value: token });
        } else if (/^[A-Za-z]/.test(token)) {
            tokens.push({ type: "San", value: token });
        }
        // Any other punctuation is ignored; curated fixtures avoid ambiguous tokens.
    }

    return tokens;
}

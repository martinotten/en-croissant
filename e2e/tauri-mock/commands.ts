// En Croissant's own Tauri commands (src/bindings/generated.ts), answered from the mock fs.
// Only what the E2E specs exercise; anything else is reported as unhandled.
import type { MockFs } from "./fs";
import { DB_INFO, GAMES, PLAYERS, TOURNAMENTS } from "./database-fixture";

function paged<T>(items: T[], options?: { page?: number | null; pageSize?: number | null } | null) {
    const page = options?.page ?? 1;
    const pageSize = options?.pageSize ?? 25;
    return items.slice((page - 1) * pageSize, page * pageSize);
}

function splitGames(pgn: string): string[] {
    return pgn
        .replace(/\r\n/g, "\n")
        .trim()
        .split(/\n\s*\n(?=\[)/)
        .filter((game) => game.trim().length > 0);
}

export function handleAppCommand(name: string, a: Record<string, any>, fs: MockFs): unknown {
    switch (name) {
        case "close_splashscreen":
            return null;
        case "kill_engines":
        case "abort_game":
            // Closing a tab stops its engines and aborts a running game.
            return null;
        case "file_exists":
            return fs.exists(a.path);
        case "lex_pgn":
            return lexPgn(a.pgn);
        case "count_pgn_games":
            return splitGames(fs.readText(a.file)).length;
        case "read_games":
            return splitGames(fs.readText(a.file)).slice(a.start, a.end + 1);
        case "get_engine_config":
            // Small UCI option list shaped like the Rust EngineConfig; numbers stand in for bigints.
            return {
                name: "Stockfish 17",
                options: [
                    { type: "spin", value: { name: "MultiPV", default: 1, min: 1, max: 4 } },
                    { type: "spin", value: { name: "Threads", default: 1, min: 1, max: 16 } },
                    { type: "spin", value: { name: "Hash", default: 128, min: 1, max: 1024 } },
                ],
            };
        case "get_sound_server_port":
            return 0;
        case "is_bmi2_compatible":
            return false;
        case "get_opening_from_fen":
        case "get_opening_from_fens":
        case "get_opening_from_name":
            return "";
        case "search_opening_name":
            return [];
        case "get_db_info":
            return DB_INFO;
        case "edit_db_info":
            // The settings panel saves title/description on mount; the fixture stays fixed.
            return null;
        case "get_games": {
            // Fixed 3-game fixture; honor page/pageSize only (sort is display-only here).
            const games = [...GAMES].sort((a, b) => b.date.localeCompare(a.date));
            return { data: paged(games, a.query?.options), count: games.length };
        }
        case "get_players":
            return { data: paged(PLAYERS, a.query?.options), count: PLAYERS.length };
        case "get_tournaments":
            return { data: paged(TOURNAMENTS, a.query?.options), count: TOURNAMENTS.length };
    }
    return undefined;
}

// Minimal PGN lexer shaped like src-tauri/src/lexer.rs (tags, movetext SAN/NAG/parens/comments/outcome).
function lexPgn(pgn: string): any[] {
    const tokens: any[] = [];
    let i = 0;
    const n = pgn.length;
    while (i < n) {
        const c = pgn[i];
        if (/\s/.test(c)) {
            i++;
            continue;
        }
        if (c === "[") {
            // Match the whole header so a "]" inside the quoted value does not end it early.
            const header = /\[\s*([^\s"\]]+)\s*"((?:[^"\\]|\\.)*)"\s*\]/y;
            header.lastIndex = i;
            const m = header.exec(pgn);
            if (m) {
                tokens.push({
                    type: "Header",
                    value: { tag: m[1], value: m[2].replace(/\\(.)/g, "$1") },
                });
                i = header.lastIndex;
            } else {
                i++; // malformed header: skip the bracket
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
            tokens.push({ type: "Comment", value: pgn.slice(i + 1, j - 1) });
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
        while (j < n && !/\s/.test(pgn[j]) && !"(){}[]".includes(pgn[j])) {
            j++;
        }
        if (j === i) {
            i++; // stray delimiter such as "]": skip it so the loop always advances
            continue;
        }
        const tok = pgn.slice(i, j);
        i = j;
        if (/^(1-0|0-1|1\/2-1\/2|\*)$/.test(tok)) tokens.push({ type: "Outcome", value: tok });
        else if (/^\d+\.{1,3}$/.test(tok)) {
            // move number, skip
        } else if (/^\$\d+$/.test(tok)) tokens.push({ type: "Nag", value: tok });
        else if (/^[A-Za-z]/.test(tok)) tokens.push({ type: "San", value: tok });
    }
    return tokens;
}

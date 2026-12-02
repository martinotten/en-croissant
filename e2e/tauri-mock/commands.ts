// En Croissant's own Tauri commands (src/bindings/generated.ts), answered from the mock fs.
// Only what the E2E specs exercise; anything else is reported as unhandled.
import type { MockFs } from "./fs";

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
        case "file_exists":
            return fs.exists(a.path);
        case "count_pgn_games":
            return splitGames(fs.readText(a.file)).length;
        case "read_games":
            return splitGames(fs.readText(a.file)).slice(a.start, a.end + 1);
    }
    return undefined;
}

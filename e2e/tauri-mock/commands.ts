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
    }
    return undefined;
}

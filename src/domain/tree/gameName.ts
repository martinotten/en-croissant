import type { GameHeaders } from "@/domain/game/headers";

export function getGameName(headers: GameHeaders) {
    if ((headers.white && headers.white !== "?") || (headers.black && headers.black !== "?")) {
        return `${headers.white} - ${headers.black}`;
    }
    if (headers.event) return headers.event;
    return "Unknown";
}

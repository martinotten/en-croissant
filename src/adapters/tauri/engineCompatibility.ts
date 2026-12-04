import { commands } from "@/bindings";

export function isBmi2Compatible(): Promise<boolean> {
    return commands.isBmi2Compatible();
}

export type EngineLog = { type: "gui" | "engine"; value: string };

export function getGameEngineLogs(gameId: string, color: string) {
    return commands.getGameEngineLogs(gameId, color);
}

export function getEngineConfig(path: string) {
    return commands.getEngineConfig(path);
}

export function fileExists(path: string) {
    return commands.fileExists(path);
}

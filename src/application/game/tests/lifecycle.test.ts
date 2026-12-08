import { describe, expect, it } from "vitest";
import { INITIAL_GAME_PHASE, nextGamePhase } from "../lifecycle";

describe("nextGamePhase", () => {
    it("starts the game from the setup screen", () => {
        expect(nextGamePhase("settingUp", { type: "gameStarted" })).toBe("playing");
    });

    it("ignores a start while a game is running or already finished", () => {
        expect(nextGamePhase("playing", { type: "gameStarted" })).toBe("playing");
        expect(nextGamePhase("gameOver", { type: "gameStarted" })).toBe("gameOver");
    });

    it("finishes a running game on the backend event", () => {
        expect(nextGamePhase("playing", { type: "gameOver" })).toBe("gameOver");
    });

    it("finishes a running game on a local abort", () => {
        expect(nextGamePhase("playing", { type: "aborted" })).toBe("gameOver");
    });

    it("ignores finish events outside a running game", () => {
        expect(nextGamePhase("settingUp", { type: "gameOver" })).toBe("settingUp");
        expect(nextGamePhase("settingUp", { type: "aborted" })).toBe("settingUp");
        expect(nextGamePhase("gameOver", { type: "gameOver" })).toBe("gameOver");
        expect(nextGamePhase("gameOver", { type: "aborted" })).toBe("gameOver");
    });

    it("returns to setup only from a finished game", () => {
        expect(nextGamePhase("gameOver", { type: "newGame" })).toBe("settingUp");
        expect(nextGamePhase("playing", { type: "newGame" })).toBe("playing");
        expect(nextGamePhase("settingUp", { type: "newGame" })).toBe("settingUp");
    });

    it("defaults the per-tab atom to the setup phase", () => {
        expect(INITIAL_GAME_PHASE).toBe("settingUp");
    });
});

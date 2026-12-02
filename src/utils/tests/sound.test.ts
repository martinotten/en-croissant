import { convertFileSrc } from "@tauri-apps/api/core";
import { resolveResource } from "@tauri-apps/api/path";
import { platform } from "@tauri-apps/plugin-os";
import { getDefaultStore } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { commands } from "@/bindings/generated";

vi.mock("@tauri-apps/api/core", () => ({ convertFileSrc: vi.fn<typeof convertFileSrc>() }));
vi.mock("@tauri-apps/api/path", () => ({ resolveResource: vi.fn<typeof resolveResource>() }));
vi.mock("@tauri-apps/plugin-os", () => ({ platform: vi.fn<typeof platform>() }));
vi.mock("@/bindings/generated", () => ({
    commands: { getSoundServerPort: vi.fn<typeof commands.getSoundServerPort>() },
}));

class FakeAudio {
    src = "";
    volume = 1;
    play = vi.fn<() => Promise<void>>(() => Promise.resolve());
}

let players: FakeAudio[] = [];

const store = getDefaultStore();

beforeEach(() => {
    vi.resetModules();
    vi.clearAllMocks();
    players = [];
    vi.stubGlobal(
        "Audio",
        class extends FakeAudio {
            constructor() {
                super();
                players.push(this);
            }
        },
    );
    vi.mocked(platform).mockReturnValue("macos");
    vi.mocked(resolveResource).mockResolvedValue("/resources/sound.mp3");
    vi.mocked(convertFileSrc).mockImplementation((path: string) => `asset://${path}`);
    vi.mocked(commands.getSoundServerPort).mockResolvedValue({ status: "ok", data: 1234 });
    vi.spyOn(Date, "now").mockReturnValue(1_000_000);
});

/**
 * The module state (audio pool, url cache, throttle) is per import, so every
 * test loads a fresh copy together with the atoms it reads.
 */
async function load() {
    const sound = await import("../sound");
    const atoms = await import("@/state/atoms/preferences/sound");
    store.set(atoms.soundCollectionAtom, "standard");
    store.set(atoms.soundVolumeAtom, 0.5);
    return { playSound: sound.playSound, atoms };
}

describe("playSound", () => {
    it("plays the move sound through a pooled audio element", async () => {
        const { playSound } = await load();

        playSound(false, false);
        await vi.waitFor(() => expect(players[0].play).toHaveBeenCalled());

        expect(resolveResource).toHaveBeenCalledWith("sound/standard/Move.mp3");
        expect(convertFileSrc).toHaveBeenCalledWith("/resources/sound.mp3");
        expect(players[0].src).toBe("asset:///resources/sound.mp3");
        expect(players[0].volume).toBe(0.5);
    });

    it("selects the capture sound", async () => {
        const { playSound } = await load();

        playSound(true, false);
        await vi.waitFor(() => expect(players[0].play).toHaveBeenCalled());

        expect(resolveResource).toHaveBeenCalledWith("sound/standard/Capture.mp3");
    });

    it("uses the check sound only for non standard collections", async () => {
        const { playSound } = await load();

        playSound(false, true);
        await vi.waitFor(() => expect(players[0].play).toHaveBeenCalled());
        expect(resolveResource).toHaveBeenCalledWith("sound/standard/Move.mp3");
    });

    it("uses the check sound for a themed collection", async () => {
        const { playSound, atoms } = await load();
        store.set(atoms.soundCollectionAtom, "fancy");

        playSound(false, true);
        await vi.waitFor(() => expect(players[0].play).toHaveBeenCalled());

        expect(resolveResource).toHaveBeenCalledWith("sound/fancy/Check.mp3");
    });

    it("caches the resolved url per collection and sound", async () => {
        const { playSound } = await load();

        playSound(false, false);
        await vi.waitFor(() => expect(resolveResource).toHaveBeenCalledTimes(1));

        vi.mocked(Date.now).mockReturnValue(1_000_500);
        playSound(false, false);
        await vi.waitFor(() => expect(players[1].play).toHaveBeenCalled());

        expect(resolveResource).toHaveBeenCalledTimes(1);
        expect(players[1].src).toBe("asset:///resources/sound.mp3");
    });

    it("throttles sounds played within 75ms", async () => {
        const { playSound } = await load();

        playSound(false, false);
        playSound(false, false);

        await vi.waitFor(() => expect(resolveResource).toHaveBeenCalledTimes(1));
        await Promise.resolve();
        expect(players.slice(1).every((player) => !player.play.mock.calls.length)).toBe(true);
    });

    it("plays through the sound server on linux", async () => {
        vi.mocked(platform).mockReturnValue("linux");
        const { playSound } = await load();

        playSound(true, false);
        await vi.waitFor(() => expect(players[0].play).toHaveBeenCalled());

        expect(commands.getSoundServerPort).toHaveBeenCalledTimes(1);
        expect(players[0].src).toBe("http://127.0.0.1:1234/standard/Capture.mp3");
        expect(resolveResource).not.toHaveBeenCalled();
    });

    it("stays silent when the sound server port is unavailable", async () => {
        vi.mocked(platform).mockReturnValue("linux");
        vi.mocked(commands.getSoundServerPort).mockResolvedValue({
            status: "error",
            error: "no port",
        });
        const { playSound } = await load();

        playSound(false, false);
        await Promise.resolve();
        await Promise.resolve();

        expect(players.every((player) => !player.play.mock.calls.length)).toBe(true);
    });

    it("stays silent when the platform cannot be detected", async () => {
        vi.mocked(platform).mockImplementation(() => {
            throw new Error("no tauri");
        });
        const { playSound } = await load();

        playSound(false, false);
        await vi.waitFor(() => expect(players[0].play).toHaveBeenCalled());

        expect(resolveResource).toHaveBeenCalledWith("sound/standard/Move.mp3");
    });

    it("stays silent when the resource cannot be resolved", async () => {
        vi.mocked(resolveResource).mockRejectedValue(new Error("missing"));
        const { playSound } = await load();

        playSound(false, false);
        await Promise.resolve();
        await Promise.resolve();

        expect(players.every((player) => !player.play.mock.calls.length)).toBe(true);
    });
});

import type { tempDir } from "@tauri-apps/api/path";
import type { importDeepLink } from "@/application/feedback/importDeepLink";
import type { commands } from "@/bindings";
import type { Token } from "@/bindings";
import { createStore } from "jotai/vanilla";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { recentFilesAtom } from "@/adapters/session/recentFiles";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { openCommandLineFile } from "@/utils/launch";

const mocks = vi.hoisted(() => ({
    tempDir: vi.fn<typeof tempDir>(),
    countPgnGames: vi.fn<typeof commands.countPgnGames>(),
    readGames: vi.fn<typeof commands.readGames>(),
    lexPgn: vi.fn<typeof commands.lexPgn>(),
    show: vi.fn<(id: string | null, message: unknown) => void>(),
    logError: vi.fn<(message: string) => void>(),
    importDeepLink:
        vi.fn<(url: string, ports: Parameters<typeof importDeepLink>[1]) => Promise<void>>(),
}));

vi.mock(import("@tauri-apps/api/path"), async (importOriginal) => ({
    ...(await importOriginal()),
    tempDir: mocks.tempDir,
}));
vi.mock("@/bindings", () => ({
    commands: {
        countPgnGames: mocks.countPgnGames,
        readGames: mocks.readGames,
        lexPgn: mocks.lexPgn,
    },
}));
vi.mock("@mantine/notifications", () => ({ notifications: { show: mocks.show } }));
vi.mock("@tauri-apps/plugin-log", () => ({ error: mocks.logError }));
vi.mock("@/application/feedback/importDeepLink", () => ({ importDeepLink: mocks.importDeepLink }));

const store = createStore();
const tokens: Token[] = [
    { type: "Header", value: { tag: "White", value: "Alice" } },
    { type: "San", value: "e4" },
    { type: "Outcome", value: "*" },
];

beforeEach(() => {
    vi.resetAllMocks();
    vi.spyOn(Math, "random").mockReturnValue(0);
    sessionStorage.clear();
    store.set(tabsAtom, []);
    store.set(activeTabAtom, null);
    store.set(recentFilesAtom, []);
    mocks.tempDir.mockResolvedValue("/tmp");
    mocks.countPgnGames.mockResolvedValue({ status: "ok", data: 1 });
    mocks.readGames.mockResolvedValue({ status: "ok", data: ["from disk"] });
    mocks.lexPgn.mockResolvedValue({ status: "ok", data: [...tokens] });
});

afterEach(() => {
    vi.restoreAllMocks();
    sessionStorage.clear();
});

test("CLI command failure shows raw Error then CLI failure, with both logs in order", async () => {
    mocks.countPgnGames.mockResolvedValue({ status: "error", error: "backend exploded" });
    const navigateToBoard = vi.fn<() => Promise<void>>(async () => undefined);

    await openCommandLineFile("/tmp/game.pgn", store, navigateToBoard);

    expect(mocks.show).toHaveBeenCalledTimes(2);
    expect(mocks.show.mock.calls[0][0]).toMatchObject({
        title: "Error",
        message: "backend exploded",
        color: "red",
        icon: expect.anything(),
    });
    expect(mocks.show.mock.calls[1][0]).toEqual({
        title: "Failed to open file",
        message: "backend exploded",
        color: "red",
    });
    expect(mocks.logError.mock.calls.map(([message]) => message)).toEqual([
        "backend exploded",
        "Failed to open command-line file: /tmp/game.pgn - Error: backend exploded",
    ]);
    expect(mocks.logError.mock.invocationCallOrder[0]).toBeLessThan(
        mocks.show.mock.invocationCallOrder[0],
    );
    expect(mocks.show.mock.invocationCallOrder[0]).toBeLessThan(
        mocks.logError.mock.invocationCallOrder[1],
    );
    expect(navigateToBoard).not.toHaveBeenCalled();
    expect(store.get(tabsAtom)).toEqual([]);
    expect(store.get(activeTabAtom)).toBeNull();
});

test("navigation failure after CLI publication retains the tab and shows the CLI failure", async () => {
    const navigateToBoard = vi.fn<() => Promise<void>>(async () => {
        throw new Error("route failed");
    });

    await openCommandLineFile("/tmp/game.pgn", store, navigateToBoard);

    expect(store.get(tabsAtom)).toMatchObject([
        { name: "Alice - ?", value: "00000000", gameOrigin: { kind: "temp_file" } },
    ]);
    expect(store.get(activeTabAtom)).toBe("00000000");
    expect(JSON.parse(sessionStorage.getItem("00000000")!)).toMatchObject({
        version: 0,
        state: { root: { children: [expect.objectContaining({ san: "e4" })] } },
    });
    expect(mocks.show).toHaveBeenCalledExactlyOnceWith({
        title: "Failed to open file",
        message: "route failed",
        color: "red",
    });
    expect(mocks.logError).toHaveBeenCalledExactlyOnceWith(
        "Failed to open command-line file: /tmp/game.pgn - Error: route failed",
    );
});

test("ignores the application protocol", async () => {
    const navigateToBoard = vi.fn<() => Promise<unknown>>(async () => undefined);

    await openCommandLineFile("encroissant://open?url=x", store, navigateToBoard);

    expect(mocks.countPgnGames).not.toHaveBeenCalled();
    expect(navigateToBoard).not.toHaveBeenCalled();
});

test("delegates deep links to the import flow", async () => {
    const { handleDeepLink } = await import("@/utils/launch");
    const navigateToBoard = vi.fn<() => Promise<unknown>>(async () => undefined);
    const setTabs = vi.fn<Parameters<typeof handleDeepLink>[1]>();
    const setActiveTab = vi.fn<Parameters<typeof handleDeepLink>[2]>();

    await handleDeepLink("https://lichess.org/abc", setTabs, setActiveTab, navigateToBoard);

    expect(mocks.importDeepLink).toHaveBeenCalledOnce();
    const [url, ports] = mocks.importDeepLink.mock.calls[0];
    expect(url).toBe("https://lichess.org/abc");
    expect(Object.keys(ports).sort()).toEqual([
        "feedback",
        "getGameFromUrl",
        "getGameName",
        "logError",
        "navigateToBoard",
        "parsePGN",
        "publishTab",
    ]);
    expect(ports.navigateToBoard).toBe(navigateToBoard);
    expect(ports.getGameName({ white: "Alice", black: "?" })).toBe("Alice - ?");
});

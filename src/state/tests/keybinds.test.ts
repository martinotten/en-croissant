import { createStore } from "jotai";
import { RESET } from "jotai/utils";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
    platform: vi.fn<() => string>(() => "linux"),
}));

vi.mock("@tauri-apps/plugin-os", () => ({ platform: mocks.platform }));

async function loadKeybinds() {
    vi.resetModules();
    return import("../keybinds");
}

type KeyMap = Record<string, { name: string; keys: string }>;

/** jotai reads the storage in `onMount`, so the atom has to be mounted first. */
function mountKeyMap(store: ReturnType<typeof createStore>, atom: Parameters<typeof store.get>[0]) {
    return store.sub(atom, () => {});
}

beforeEach(() => {
    localStorage.clear();
    mocks.platform.mockReturnValue("linux");
});

describe("keyMapAtom", () => {
    it("uses ctrl as the meta key off macOS", async () => {
        const { keyMapAtom } = await loadKeybinds();
        const store = createStore();

        const keymap = store.get(keyMapAtom) as KeyMap;

        expect(keymap.NEW_TAB.keys).toBe("ctrl+t");
        expect(keymap.SWAP_ORIENTATION.keys).toBe("f");
        expect(Object.keys(keymap)).toContain("TOGGLE_SIDEBAR");
    });

    it("pins every default binding", async () => {
        const { keyMapAtom } = await loadKeybinds();
        const store = createStore();

        const keymap = store.get(keyMapAtom) as KeyMap;

        expect(keymap).toEqual({
            NEW_TAB: { name: "New tab", keys: "ctrl+t" },
            CLOSE_TAB: { name: "Close tab", keys: "ctrl+w" },
            OPEN_FILE: { name: "Open File", keys: "ctrl+o" },
            SAVE_FILE: { name: "Save File", keys: "ctrl+s" },
            COPY_PGN: { name: "Copy PGN", keys: "ctrl+k" },
            SWAP_ORIENTATION: { name: "Swap orientation", keys: "f" },
            CLEAR_SHAPES: { name: "Clear shapes", keys: "ctrl+l" },
            NEXT_MOVE: { name: "Next move", keys: "arrowright" },
            PREVIOUS_MOVE: { name: "Previous move", keys: "arrowleft" },
            GO_TO_BRANCH_START: { name: "Go to start of branch", keys: "arrowup" },
            GO_TO_BRANCH_END: { name: "Go to end of branch", keys: "arrowdown" },
            GO_TO_START: { name: "Go to start of game", keys: "shift+arrowup" },
            GO_TO_END: { name: "Go to end of game", keys: "shift+down" },
            NEXT_BRANCH: { name: "Next branch", keys: "c" },
            PREVIOUS_BRANCH: { name: "Previous branch", keys: "x" },
            NEXT_BRANCHING: { name: "Next branching point", keys: "shift+arrowright" },
            PREVIOUS_BRANCHING: { name: "Previous branching point", keys: "shift+arrowleft" },
            DELETE_MOVE: { name: "Delete move", keys: "delete" },
            CYCLE_TABS: { name: "Cycle tabs", keys: "ctrl+tab" },
            REVERSE_CYCLE_TABS: { name: "Reverse cycle tabs", keys: "ctrl+shift+tab" },
            TOGGLE_EVAL_BAR: { name: "Toggle Eval Bar and Arrows", keys: "z" },
            PRACTICE_TAB: { name: "Go to practice tab", keys: "p" },
            ANALYSIS_TAB: { name: "Go to analysis tab", keys: "a" },
            DATABASE_TAB: { name: "Go to database tab", keys: "b" },
            ANNOTATE_TAB: { name: "Go to annotate tab", keys: "d" },
            INFO_TAB: { name: "Go to info tab", keys: "i" },
            ANNOTATION_BRILLIANT: { name: "Toggle brilliant move annotation", keys: "1" },
            ANNOTATION_GOOD: { name: "Toggle good move annotation", keys: "2" },
            ANNOTATION_INTERESTING: { name: "Toggle interesting move annotation", keys: "3" },
            ANNOTATION_DUBIOUS: { name: "Toggle dubious move annotation", keys: "4" },
            ANNOTATION_MISTAKE: { name: "Toggle mistake move annotation", keys: "5" },
            ANNOTATION_BLUNDER: { name: "Toggle blunder move annotation", keys: "6" },
            TOGGLE_ALL_ENGINES: { name: "Toggle all engines", keys: "ctrl+a" },
            TOGGLE_BLUR: { name: "Toggle blur", keys: "ctrl+b" },
            GENERATE_REPORT: { name: "Generate game report", keys: "f12" },
            PREVIOUS_GAME: { name: "Previous game", keys: "pageup" },
            NEXT_GAME: { name: "Next game", keys: "pagedown" },
            TOGGLE_SIDEBAR: { name: "Toggle Sidebar", keys: "ctrl+shift+b" },
            TOGGLE_TAB_BAR: { name: "Toggle Tab Bar", keys: "ctrl+shift+t" },
        });
    });

    it("uses cmd as the meta key on macOS", async () => {
        mocks.platform.mockReturnValue("macos");
        const { keyMapAtom } = await loadKeybinds();
        const store = createStore();

        const keymap = store.get(keyMapAtom) as KeyMap;

        expect(keymap.NEW_TAB.keys).toBe("cmd+t");
    });

    it("returns the defaults when nothing is stored", async () => {
        const { keyMapAtom } = await loadKeybinds();
        const store = createStore();

        const unmount = mountKeyMap(store, keyMapAtom);
        const keymap = store.get(keyMapAtom) as KeyMap;
        unmount();

        expect(keymap.ANNOTATION_BLUNDER.keys).toBe("6");
    });

    it("merges stored bindings with keys added in a later release", async () => {
        localStorage.setItem("keybinds", JSON.stringify({ NEW_TAB: { name: "Open", keys: "x" } }));
        const { keyMapAtom } = await loadKeybinds();
        const store = createStore();

        const unmount = mountKeyMap(store, keyMapAtom);
        const keymap = store.get(keyMapAtom) as KeyMap;
        unmount();

        expect(keymap.NEW_TAB.keys).toBe("x");
        // a binding that was not in the stored payload falls back to the default
        expect(keymap.CLOSE_TAB.keys).toBe("ctrl+w");
    });

    it("rewrites the meta prefix before storing", async () => {
        const { keyMapAtom } = await loadKeybinds();
        const store = createStore();

        const keymap = store.get(keyMapAtom) as KeyMap;
        store.set(keyMapAtom, { ...keymap, NEW_TAB: { name: "New tab", keys: "meta+t" } });

        expect(JSON.parse(localStorage.getItem("keybinds")!).NEW_TAB.keys).toBe("ctrl+t");
    });

    it("removes the stored bindings", async () => {
        const { keyMapAtom } = await loadKeybinds();
        const store = createStore();

        store.set(keyMapAtom, { NEW_TAB: { name: "New tab", keys: "meta+t" } } as KeyMap);
        expect(localStorage.getItem("keybinds")).not.toBeNull();

        store.set(keyMapAtom, RESET);
        expect(localStorage.getItem("keybinds")).toBeNull();
    });
});

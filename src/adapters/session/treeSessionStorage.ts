import type { TreeState } from "@/domain/tree/node";

const DEBOUNCE_MS = 300;
type StoredTreeState = TreeState & { practicePath?: number[] | null };
type StoredTreeValue = { state: StoredTreeState; version?: number };
const pendingWrites = new Map<string, StoredTreeValue>();
let flushTimeout: ReturnType<typeof setTimeout> | null = null;

function flush() {
    for (const [name, value] of pendingWrites) {
        sessionStorage.setItem(name, JSON.stringify(value));
    }
    pendingWrites.clear();
}

function scheduleFlush() {
    if (flushTimeout) clearTimeout(flushTimeout);
    flushTimeout = setTimeout(() => {
        flushTimeout = null;
        flush();
    }, DEBOUNCE_MS);
}

function bindFlushHandlers() {
    if (typeof window === "undefined") return;
    const flushAndClearTimeout = () => {
        if (flushTimeout) {
            clearTimeout(flushTimeout);
            flushTimeout = null;
        }
        flush();
    };
    window.addEventListener("beforeunload", flushAndClearTimeout);
    window.addEventListener("pagehide", flushAndClearTimeout);
}

bindFlushHandlers();

// The one version contract (S-31/S-32): every seed writer and the tree
// store's persist config use TREE_SESSION_VERSION — zustand's hydration
// compares the numeric version, so the constant keeps the writers and the
// reader honest.
export const TREE_SESSION_VERSION = 0;

export function newTreeSessionValue(state: TreeState): StoredTreeValue {
    return { version: TREE_SESSION_VERSION, state };
}

export const treeSessionStorage = {
    getItem(name: string): StoredTreeValue | null {
        const pending = pendingWrites.get(name);
        if (pending) return pending;
        const stored = sessionStorage.getItem(name);
        if (!stored) return null;
        try {
            return JSON.parse(stored) as StoredTreeValue;
        } catch {
            // S-30: a truncated or hand-edited entry reads as absent (repair)
            // instead of throwing during zustand persist hydration.
            return null;
        }
    },
    setItem(name: string, value: StoredTreeValue): void {
        pendingWrites.set(name, value);
        scheduleFlush();
    },
    removeItem(name: string): void {
        pendingWrites.delete(name);
        sessionStorage.removeItem(name);
    },
};

export function seedTreeSession(tabId: string, tree: TreeState) {
    // A seed and a pending debounced write for the same id must never
    // disagree: the seed drops any pending write first.
    pendingWrites.delete(tabId);
    sessionStorage.setItem(tabId, JSON.stringify(newTreeSessionValue(tree)));
}

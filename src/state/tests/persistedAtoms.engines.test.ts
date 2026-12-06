import { resolve } from "@tauri-apps/api/path";
import { createStore } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { enginesAtom } from "@/state/atoms/engines";
import type { LocalEngine } from "@/utils/engines";

const mocks = vi.hoisted(() => ({
    readTextFile: vi.fn<() => Promise<string>>(),
    writeTextFile: vi.fn<() => Promise<void>>(),
    exists: vi.fn<() => Promise<boolean>>(async () => true),
    mkdir: vi.fn<() => Promise<void>>(async () => undefined),
}));

vi.mock("@tauri-apps/plugin-fs", () => ({
    readTextFile: mocks.readTextFile,
    writeTextFile: mocks.writeTextFile,
    exists: mocks.exists,
    readDir: vi.fn<() => Promise<never[]>>(async () => []),
    mkdir: mocks.mkdir,
}));
vi.mock("@/utils/directories", () => ({
    getEnginesDir: vi.fn<() => Promise<string>>(async () => "/engines"),
}));
vi.mock("@tauri-apps/api/path", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@tauri-apps/api/path")>();
    return {
        ...actual,
        resolve: vi.fn<(...p: string[]) => Promise<string>>(async (...p: string[]) =>
            p.join("/").replace(/\/+/g, "/"),
        ),
        dirname: vi.fn<(p: string) => Promise<string>>(async (p: string) =>
            p.slice(0, p.lastIndexOf("/")),
        ),
    };
});
// the zod-storage catch path calls warn() without awaiting it; the Tauri runtime is absent in jsdom
vi.mock("@tauri-apps/plugin-log", () => ({ warn: vi.fn<(message: string) => void>() }));

const makeLocalEngine = (overrides: Partial<LocalEngine> = {}): LocalEngine => ({
    type: "local",
    id: "engine-a",
    name: "Engine A",
    version: "1.0.0",
    path: "/usr/bin/engine-a",
    loaded: false,
    ...overrides,
});

beforeEach(() => {
    localStorage.clear();
    vi.clearAllMocks();
    mocks.exists.mockResolvedValue(true);
    mocks.mkdir.mockResolvedValue(undefined);
    mocks.readTextFile.mockResolvedValue("[]");
});

describe("enginesAtom", () => {
    it("returns [] before the load finishes", () => {
        mocks.readTextFile.mockReturnValue(new Promise(() => {}));
        const store = createStore();
        store.sub(enginesAtom, () => {});
        expect(store.get(enginesAtom)).toEqual([]);
    });

    it("reads the file at /engines/engines.json (key stripped of its engines/ prefix)", async () => {
        const store = createStore();
        store.sub(enginesAtom, () => {});
        await vi.waitFor(() => expect(mocks.readTextFile).toHaveBeenCalled());
        expect(mocks.readTextFile).toHaveBeenCalledWith("/engines/engines.json");
    });

    it("loads two valid local engines", async () => {
        const engines = [
            makeLocalEngine(),
            makeLocalEngine({
                id: "engine-b",
                name: "Engine B",
                path: "/usr/bin/engine-b",
                loaded: true,
            }),
        ];
        mocks.readTextFile.mockResolvedValue(JSON.stringify(engines));
        const store = createStore();
        store.sub(enginesAtom, () => {});
        await vi.waitFor(() => expect(store.get(enginesAtom)).toEqual(engines));
    });

    it("renames duplicate ids, keeping the first occurrence", async () => {
        const engines = [makeLocalEngine(), makeLocalEngine({ name: "Engine A again" })];
        mocks.readTextFile.mockResolvedValue(JSON.stringify(engines));
        const store = createStore();
        store.sub(enginesAtom, () => {});
        await vi.waitFor(() => expect(store.get(enginesAtom)).toHaveLength(2));
        const loaded = store.get(enginesAtom);
        expect(loaded?.[0].id).toBe("engine-a");
        expect(loaded?.[1].id).not.toBe("engine-a");
        expect(typeof loaded?.[1].id).toBe("string");
    });

    it("drops invalid entries and keeps the valid ones", async () => {
        const validA = makeLocalEngine();
        const validC = makeLocalEngine({
            id: "engine-c",
            name: "Engine C",
            path: "/usr/bin/engine-c",
        });
        const content = [validA, { type: "local", name: "Broken" }, validC];
        mocks.readTextFile.mockResolvedValue(JSON.stringify(content));
        const store = createStore();
        store.sub(enginesAtom, () => {});
        await vi.waitFor(() => expect(store.get(enginesAtom)).toEqual([validA, validC]));
    });

    it("returns [] when the read fails (missing file)", async () => {
        mocks.readTextFile.mockRejectedValue(new Error("missing"));
        const store = createStore();
        store.sub(enginesAtom, () => {});
        await vi.waitFor(() => expect(mocks.readTextFile).toHaveBeenCalled());
        await vi.waitFor(() => expect(store.get(enginesAtom)).toEqual([]));
    });

    it("writes JSON to /engines/engines.json on set", async () => {
        const engine = makeLocalEngine();
        const store = createStore();
        store.set(enginesAtom, [engine]);
        await vi.waitFor(() =>
            expect(mocks.writeTextFile).toHaveBeenCalledWith(
                "/engines/engines.json",
                JSON.stringify([engine], null, 4),
            ),
        );
    });

    it("does not write to localStorage", async () => {
        const store = createStore();
        store.set(enginesAtom, [makeLocalEngine()]);
        await vi.waitFor(() => expect(mocks.writeTextFile).toHaveBeenCalled());
        expect(localStorage.getItem("engines/engines.json")).toBeNull();
    });

    it("drops the whole value when it is not an array", async () => {
        mocks.readTextFile.mockResolvedValue('{"engine-a": 1}');
        const store = createStore();
        store.sub(enginesAtom, () => {});

        // the outer catch resets the whole list, so it is written back empty
        await vi.waitFor(() =>
            expect(mocks.writeTextFile).toHaveBeenCalledWith("/engines/engines.json", "[]"),
        );
        expect(store.get(enginesAtom)).toEqual([]);
    });
});

describe("engines storage paths", () => {
    it("creates the parent directory for a windows style path", async () => {
        vi.mocked(resolve).mockResolvedValueOnce("C:\\app\\engines\\engines.json");
        mocks.exists.mockResolvedValueOnce(false);
        const store = createStore();

        store.set(enginesAtom, [makeLocalEngine()]);
        await vi.waitFor(() => expect(mocks.mkdir).toHaveBeenCalled());

        expect(mocks.mkdir).toHaveBeenCalledWith("C:\\app\\engines", { recursive: true });
    });

    it("creates the parent directory for a unix style path", async () => {
        vi.mocked(resolve).mockResolvedValueOnce("/app/engines/engines.json");
        mocks.exists.mockResolvedValueOnce(false);
        const store = createStore();

        store.set(enginesAtom, [makeLocalEngine()]);
        await vi.waitFor(() => expect(mocks.mkdir).toHaveBeenCalled());

        expect(mocks.mkdir).toHaveBeenCalledWith("/app/engines", { recursive: true });
    });

    it("leaves an existing parent directory alone", async () => {
        vi.mocked(resolve).mockResolvedValueOnce("/app/engines/engines.json");
        mocks.exists.mockResolvedValue(true);
        const store = createStore();

        store.set(enginesAtom, [makeLocalEngine()]);
        await vi.waitFor(() => expect(mocks.writeTextFile).toHaveBeenCalled());

        expect(mocks.exists).toHaveBeenCalledWith("/app/engines");
        expect(mocks.mkdir).not.toHaveBeenCalled();
    });

    it("skips the parent directory when the path has no separator", async () => {
        vi.mocked(resolve).mockResolvedValueOnce("engines.json");
        const store = createStore();

        store.set(enginesAtom, [makeLocalEngine()]);
        await vi.waitFor(() => expect(mocks.writeTextFile).toHaveBeenCalled());

        expect(mocks.exists).not.toHaveBeenCalled();
        expect(mocks.mkdir).not.toHaveBeenCalled();
    });

    it("skips the parent directory when the parent is the root", async () => {
        vi.mocked(resolve).mockResolvedValueOnce("/engines.json");
        const store = createStore();

        store.set(enginesAtom, [makeLocalEngine()]);
        await vi.waitFor(() => expect(mocks.writeTextFile).toHaveBeenCalled());

        // an empty parent is skipped before it is even looked up
        expect(mocks.exists).not.toHaveBeenCalled();
        expect(mocks.mkdir).not.toHaveBeenCalled();
    });
});

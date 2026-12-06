import { warn } from "@tauri-apps/plugin-log";
import type { AsyncStringStorage, SyncStringStorage } from "jotai/vanilla/utils/atomWithStorage";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { createAsyncZodStorage, createZodStorage } from "@/state/utils";

vi.mock("@tauri-apps/plugin-log", () => ({
    warn: vi.fn<(message: string) => Promise<void>>(),
    error: vi.fn<(message: string) => Promise<void>>(),
}));

const schema = z.object({ name: z.string(), size: z.number() });

function syncStorage(initial: string | null = null) {
    const values = new Map<string, string>();
    if (initial !== null) values.set("key", initial);
    const storage: SyncStringStorage = {
        getItem: vi.fn<(key: string) => string | null>((key) => values.get(key) ?? null),
        setItem: vi.fn<(key: string, value: string) => void>(
            (key, value) => void values.set(key, value),
        ),
        removeItem: vi.fn<(key: string) => void>((key) => void values.delete(key)),
    };
    return { storage, values };
}

function asyncStorage(initial: string | null = null) {
    const values = new Map<string, string>();
    if (initial !== null) values.set("key", initial);
    const storage: AsyncStringStorage = {
        getItem: vi.fn<(key: string) => Promise<string | null>>(
            async (key) => values.get(key) ?? null,
        ),
        setItem: vi.fn<(key: string, value: string) => Promise<void>>(
            async (key, value) => void values.set(key, value),
        ),
        removeItem: vi.fn<(key: string) => Promise<void>>(async (key) => void values.delete(key)),
    };
    return { storage, values };
}

const fallback = { name: "fallback", size: 0 };

describe("createZodStorage", () => {
    it("returns the initial value when nothing is stored", () => {
        const { storage } = syncStorage();

        expect(createZodStorage(schema, storage).getItem("key", fallback)).toEqual(fallback);
        // an absent value is not a value to repair
        expect(storage.setItem).not.toHaveBeenCalled();
    });

    it("parses a stored value", () => {
        const { storage } = syncStorage(JSON.stringify({ name: "a", size: 1 }));

        expect(createZodStorage(schema, storage).getItem("key", fallback)).toEqual({
            name: "a",
            size: 1,
        });
        // a value the schema leaves alone is never written back
        expect(storage.setItem).not.toHaveBeenCalled();
    });

    it("writes back values that the schema normalized", () => {
        const normalizing = z.object({ name: z.string().trim(), size: z.number().default(0) });
        const { storage, values } = syncStorage(JSON.stringify({ name: " padded " }));
        const zodStorage = createZodStorage(normalizing, storage);

        expect(zodStorage.getItem("key", { name: "", size: -1 })).toEqual({
            name: "padded",
            size: 0,
        });
        expect(JSON.parse(values.get("key") ?? "{}")).toEqual({ name: "padded", size: 0 });
    });

    it("resets invalid json to the initial value", () => {
        const { storage, values } = syncStorage("{oops");

        expect(createZodStorage(schema, storage).getItem("key", fallback)).toEqual(fallback);
        expect(JSON.parse(values.get("key") ?? "{}")).toEqual(fallback);
        expect(warn).toHaveBeenCalledWith("Invalid value for key: {oops");
    });

    it("resets invalid values to the initial value", () => {
        const { storage, values } = syncStorage(JSON.stringify({ name: 5 }));

        expect(createZodStorage(schema, storage).getItem("key", fallback)).toEqual(fallback);
        expect(JSON.parse(values.get("key") ?? "{}")).toEqual(fallback);
    });

    it("stores and removes values", () => {
        const { storage, values } = syncStorage();
        const zodStorage = createZodStorage(schema, storage);

        zodStorage.setItem("key", { name: "b", size: 2 });
        expect(JSON.parse(values.get("key") ?? "{}")).toEqual({ name: "b", size: 2 });

        zodStorage.removeItem("key");
        expect(values.has("key")).toBe(false);
    });
});

describe("createAsyncZodStorage", () => {
    it("returns the initial value when nothing is stored", async () => {
        const { storage } = asyncStorage();

        await expect(
            createAsyncZodStorage(schema, storage).getItem("key", fallback),
        ).resolves.toEqual(fallback);
        expect(storage.setItem).not.toHaveBeenCalled();
    });

    it("parses a stored value", async () => {
        const { storage } = asyncStorage(JSON.stringify({ name: "a", size: 1 }));

        await expect(
            createAsyncZodStorage(schema, storage).getItem("key", fallback),
        ).resolves.toEqual({ name: "a", size: 1 });
        expect(storage.setItem).not.toHaveBeenCalled();
    });

    it("writes back values that the schema normalized", async () => {
        const normalizing = z.object({ name: z.string().trim(), size: z.number().default(0) });
        const { storage, values } = asyncStorage(JSON.stringify({ name: " padded " }));

        await createAsyncZodStorage(normalizing, storage).getItem("key", { name: "", size: -1 });

        expect(JSON.parse(values.get("key") ?? "{}")).toEqual({ name: "padded", size: 0 });
    });

    it("resets invalid values to the initial value", async () => {
        const { storage, values } = asyncStorage(JSON.stringify({ name: 5 }));

        await expect(
            createAsyncZodStorage(schema, storage).getItem("key", fallback),
        ).resolves.toEqual(fallback);
        expect(JSON.parse(values.get("key") ?? "{}")).toEqual(fallback);
        expect(warn).toHaveBeenCalledWith(expect.stringContaining("Invalid value for key: "));
    });

    it("falls back to the initial value when reading throws", async () => {
        const { storage } = asyncStorage();
        vi.mocked(storage.getItem).mockRejectedValueOnce(new Error("boom"));

        await expect(
            createAsyncZodStorage(schema, storage).getItem("key", fallback),
        ).resolves.toEqual(fallback);
        expect(warn).toHaveBeenCalledWith("Error getting key: Error: boom");
    });

    it("stores and removes values", async () => {
        const { storage, values } = asyncStorage();
        const zodStorage = createAsyncZodStorage(schema, storage);

        await zodStorage.setItem("key", { name: "b", size: 2 });
        expect(JSON.parse(values.get("key") ?? "{}")).toEqual({ name: "b", size: 2 });

        await zodStorage.removeItem("key");
        expect(values.has("key")).toBe(false);
    });
});

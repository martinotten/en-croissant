import { createStore } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { referenceDbAtom } from "@/state/atoms/databases";

const getDbInfo = vi.hoisted(() => vi.fn<(path: string) => Promise<unknown>>());
vi.mock("@/bindings", async (importOriginal) => ({
    ...(await importOriginal<typeof import("@/bindings")>()),
    commands: { getDbInfo },
}));

function flushAtoms() {
    return new Promise((resolve) => setTimeout(resolve, 0));
}

describe("referenceDbAtom", () => {
    beforeEach(() => {
        localStorage.clear();
        getDbInfo.mockReset();
    });

    it("returns null and does not call getDbInfo when no path is stored", async () => {
        const store = createStore();
        store.sub(referenceDbAtom, () => {});
        await flushAtoms();

        expect(store.get(referenceDbAtom)).toBeNull();
        expect(getDbInfo).not.toHaveBeenCalled();
    });

    it("returns the path when getDbInfo reports ok and needs_conversion is false", async () => {
        localStorage.setItem("reference-database", JSON.stringify("/ref.db3"));
        getDbInfo.mockResolvedValue({ status: "ok", data: { needs_conversion: false } });
        const store = createStore();
        store.sub(referenceDbAtom, () => {});

        await vi.waitFor(() => expect(store.get(referenceDbAtom)).toBe("/ref.db3"));
        expect(getDbInfo).toHaveBeenCalledWith("/ref.db3");
    });

    it.each([
        ["ok with needs_conversion true", { status: "ok", data: { needs_conversion: true } }],
        ["status error", { status: "error", error: "boom" }],
        ["rejected promise", new Error("boom")],
    ])("returns null for %s", async (_name, result) => {
        localStorage.setItem("reference-database", JSON.stringify("/ref.db3"));
        if (result instanceof Error) {
            getDbInfo.mockRejectedValue(result);
        } else {
            getDbInfo.mockResolvedValue(result);
        }
        const store = createStore();
        store.sub(referenceDbAtom, () => {});

        await vi.waitFor(() => expect(getDbInfo).toHaveBeenCalledWith("/ref.db3"));
        await flushAtoms();
        expect(store.get(referenceDbAtom)).toBeNull();
    });

    it("returns the unwrap fallback before getDbInfo resolves", () => {
        localStorage.setItem("reference-database", JSON.stringify("/ref.db3"));
        getDbInfo.mockReturnValue(new Promise(() => {}));
        const store = createStore();
        store.sub(referenceDbAtom, () => {});

        expect(store.get(referenceDbAtom)).toBeNull();
        expect(getDbInfo).toHaveBeenCalledWith("/ref.db3");
    });
});

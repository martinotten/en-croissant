import { expect, test } from "vitest";
import { shouldUseWebChrome } from "../webChrome";

test("web chrome replaces native chrome only on win32/linux with the native bar off", () => {
    expect(shouldUseWebChrome(false, "win32")).toBe(true);
    expect(shouldUseWebChrome(false, "linux")).toBe(true);
    expect(shouldUseWebChrome(false, "darwin")).toBe(false);
    expect(shouldUseWebChrome(false, undefined)).toBe(false);
    expect(shouldUseWebChrome(true, "win32")).toBe(false);
    expect(shouldUseWebChrome(true, "linux")).toBe(false);
    expect(shouldUseWebChrome(true, "darwin")).toBe(false);
});

test("the native-menu path is the exact complement of the old inline condition", () => {
    // The pre-split code tested `isNative || (VITE_PLATFORM !== "win32" && VITE_PLATFORM !== "linux")`
    // to decide between the real application menu and an empty one.
    for (const isNative of [true, false]) {
        for (const platform of ["win32", "linux", "darwin", undefined]) {
            const oldNativePath = isNative || (platform !== "win32" && platform !== "linux");
            expect(!shouldUseWebChrome(isNative, platform)).toBe(oldNativePath);
        }
    }
});

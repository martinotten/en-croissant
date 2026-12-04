import { beforeEach, expect, test, vi } from "vitest";
import { flush, renderHook } from "@/tests/harness";
import type { MenuGroup } from "@/adapters/tauri/nativeMenu";
import { useNativeMenu } from "../useNativeMenu";

const mocks = vi.hoisted(() => ({
    menuNew: vi.fn<() => Promise<{ setAsAppMenu: () => void }>>(),
    setDecorations: vi.fn<() => Promise<void>>(),
    swrData: undefined as { setAsAppMenu: () => void } | undefined,
}));

vi.mock("swr/immutable", () => ({ default: () => ({ data: mocks.swrData }) }));

// nativeMenu.ts statically imports all four constructors, so the mock must
// provide every one of them even though only Menu is used here.
vi.mock("@tauri-apps/api/menu", () => ({
    Menu: { new: mocks.menuNew },
    MenuItem: { new: vi.fn<() => Promise<unknown>>() },
    PredefinedMenuItem: { new: vi.fn<() => Promise<unknown>>() },
    Submenu: { new: vi.fn<() => Promise<unknown>>() },
}));

vi.mock("@tauri-apps/api/window", () => ({
    getCurrentWindow: () => ({ setDecorations: mocks.setDecorations }),
}));

beforeEach(() => {
    vi.clearAllMocks();
    mocks.swrData = undefined;
});

const menuActions: MenuGroup[] = [{ label: "File", options: [] }];

test("native chrome applies the built menu and keeps decorations", () => {
    const setAsAppMenu = vi.fn<() => void>();
    mocks.swrData = { setAsAppMenu };

    renderHook(() => useNativeMenu(menuActions, false));

    expect(setAsAppMenu).toHaveBeenCalledTimes(1);
    expect(mocks.setDecorations).toHaveBeenCalledWith(true);
    expect(mocks.menuNew).not.toHaveBeenCalled();
});

test("web chrome installs an empty app menu and removes decorations", async () => {
    const emptyMenu = vi.fn<() => void>();
    mocks.menuNew.mockResolvedValue({ setAsAppMenu: emptyMenu });
    const builtMenu = vi.fn<() => void>();
    mocks.swrData = { setAsAppMenu: builtMenu };

    renderHook(() => useNativeMenu(menuActions, true));
    await flush();

    expect(mocks.menuNew).toHaveBeenCalledTimes(1);
    expect(emptyMenu).toHaveBeenCalledTimes(1);
    expect(mocks.setDecorations).toHaveBeenCalledWith(false);
    expect(builtMenu).not.toHaveBeenCalled();
});

test("does nothing before the menu exists", () => {
    renderHook(() => useNativeMenu(menuActions, false));

    expect(mocks.setDecorations).not.toHaveBeenCalled();
    expect(mocks.menuNew).not.toHaveBeenCalled();
});

import { beforeEach, expect, test, vi } from "vitest";

const menuMocks = vi.hoisted(() => ({
    menuNew: vi.fn<(options: { items: unknown[] }) => Promise<unknown>>(),
    menuItemNew: vi.fn<(options: Record<string, unknown>) => Promise<unknown>>(),
    predefinedMenuItemNew: vi.fn<(options: Record<string, unknown>) => Promise<unknown>>(),
    submenuNew: vi.fn<(options: Record<string, unknown>) => Promise<unknown>>(),
}));

vi.mock("@tauri-apps/api/menu", () => ({
    Menu: { new: menuMocks.menuNew },
    MenuItem: { new: menuMocks.menuItemNew },
    PredefinedMenuItem: { new: menuMocks.predefinedMenuItemNew },
    Submenu: { new: menuMocks.submenuNew },
}));

import { createMenu } from "./nativeMenu";

beforeEach(() => {
    vi.clearAllMocks();
});

test("maps each group to a submenu and passes the submenus to Menu.new in order", async () => {
    menuMocks.submenuNew
        .mockResolvedValueOnce({ text: "File" })
        .mockResolvedValueOnce({ text: "Help" });
    const menu = { setAsAppMenu: vi.fn<() => void>() };
    menuMocks.menuNew.mockResolvedValue(menu);

    const result = await createMenu([
        { label: "File", options: [] },
        { label: "Help", options: [] },
    ]);

    expect(menuMocks.submenuNew.mock.calls).toEqual([
        [{ text: "File", items: [] }],
        [{ text: "Help", items: [] }],
    ]);
    expect(menuMocks.menuNew).toHaveBeenCalledWith({
        items: [{ text: "File" }, { text: "Help" }],
    });
    expect(result).toBe(menu);
});

test("turns a divider option into a predefined separator", async () => {
    await createMenu([{ label: "File", options: [{ label: "divider" }] }]);

    expect(menuMocks.predefinedMenuItemNew).toHaveBeenCalledWith({ item: "Separator" });
    expect(menuMocks.menuItemNew).not.toHaveBeenCalled();
});

test("keeps predefined items like Hide as predefined menu items", async () => {
    await createMenu([{ label: "Application Menu", options: [{ label: "Hide", item: "Hide" }] }]);

    expect(menuMocks.predefinedMenuItemNew).toHaveBeenCalledWith({ text: "Hide", item: "Hide" });
    expect(menuMocks.menuItemNew).not.toHaveBeenCalled();
});

test("maps regular options to menu items with id, text, accelerator and action", async () => {
    const action = vi.fn<() => void>();

    await createMenu([
        {
            label: "File",
            options: [{ label: "New tab", id: "new_tab", shortcut: "cmd+t", action }],
        },
    ]);

    expect(menuMocks.menuItemNew).toHaveBeenCalledWith({
        id: "new_tab",
        text: "New tab",
        accelerator: "cmd+t",
        action,
    });
});

test("preserves option order inside a group", async () => {
    menuMocks.menuItemNew.mockResolvedValue("item");
    menuMocks.predefinedMenuItemNew.mockResolvedValue("predefined");

    await createMenu([
        {
            label: "File",
            options: [
                { label: "New tab", id: "new_tab", action: vi.fn<() => void>() },
                { label: "divider" },
                { label: "Quit", item: "Quit" },
            ],
        },
    ]);

    const submenuOptions = menuMocks.submenuNew.mock.calls[0][0] as { items: unknown[] };
    expect(submenuOptions.items).toEqual(["item", "predefined", "predefined"]);
});

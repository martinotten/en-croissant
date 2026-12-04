import { Menu, MenuItem, PredefinedMenuItem, Submenu } from "@tauri-apps/api/menu";
import { match } from "ts-pattern";

export type MenuGroup = {
    label: string;
    options: MenuAction[];
};

export type MenuAction = {
    id?: string;
    label: string;
    shortcut?: string;
    action?: () => void;
    item?: "Hide" | "Copy" | "Cut" | "Paste" | "SelectAll" | "Undo" | "Redo" | "Quit";
};

export async function createMenu(menuActions: MenuGroup[]) {
    const items = await Promise.all(
        menuActions.map(async (group) => {
            const submenuItems = await Promise.all(
                group.options.map(async (option) => {
                    return match(option.label)
                        .with("divider", () =>
                            PredefinedMenuItem.new({
                                item: "Separator",
                            }),
                        )
                        .otherwise(() => {
                            if (option.item) {
                                return PredefinedMenuItem.new({
                                    text: option.label,
                                    item: option.item,
                                });
                            }

                            return MenuItem.new({
                                id: option.id,
                                text: option.label,
                                accelerator: option.shortcut,
                                action: option.action,
                            });
                        });
                }),
            );

            return Submenu.new({
                text: group.label,
                items: submenuItems,
            });
        }),
    );

    return Menu.new({
        items: items,
    });
}

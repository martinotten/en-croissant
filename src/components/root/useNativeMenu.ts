import { Menu } from "@tauri-apps/api/menu";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { useEffect } from "react";
import useSWRImmutable from "swr/immutable";
import { createMenu, type MenuGroup } from "@/adapters/tauri/nativeMenu";

// `usesWebChrome` is true when the custom web titlebar replaces the native
// window chrome (non-native bar on win32/linux). Native chrome gets the real
// application menu; web chrome gets an empty one and undecorated window.
export function useNativeMenu(menuActions: MenuGroup[], usesWebChrome: boolean) {
    const { data: menu } = useSWRImmutable(["menu", menuActions], () => createMenu(menuActions));

    useEffect(() => {
        if (!menu) return;
        if (!usesWebChrome) {
            menu.setAsAppMenu();
            getCurrentWindow().setDecorations(true);
        } else {
            Menu.new().then((m) => m.setAsAppMenu());
            getCurrentWindow().setDecorations(false);
        }
    }, [menu, usesWebChrome]);
}

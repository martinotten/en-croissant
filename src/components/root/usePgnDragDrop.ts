import { useNavigate } from "@tanstack/react-router";
import { TauriEvent } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { useAtom } from "jotai";
import { useEffect } from "react";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { openFile } from "@/utils/files";

export function usePgnDragDrop() {
    const navigate = useNavigate();

    const [, setTabs] = useAtom(tabsAtom);
    const [, setActiveTab] = useAtom(activeTabAtom);

    useEffect(() => {
        const unlisten = getCurrentWindow().listen(TauriEvent.DRAG_DROP, (event) => {
            const payload = event.payload as { paths: string[] };
            if (payload?.paths) {
                const pgnFiles = payload.paths.filter((path) =>
                    path.toLowerCase().endsWith(".pgn"),
                );

                if (pgnFiles.length > 0) {
                    navigate({ to: "/" });
                    for (const file of pgnFiles) {
                        openFile(file, setTabs, setActiveTab);
                    }
                }
            }
        });

        return () => {
            unlisten.then((fn) => fn());
        };
    }, [navigate, setTabs, setActiveTab]);
}

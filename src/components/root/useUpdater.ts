import { notifications } from "@mantine/notifications";
import { ask, message } from "@tauri-apps/plugin-dialog";
import { error } from "@tauri-apps/plugin-log";
import { relaunch } from "@tauri-apps/plugin-process";
import { check } from "@tauri-apps/plugin-updater";
import { useCallback, useRef } from "react";
import { useTranslation } from "react-i18next";

export function useUpdater() {
    const { t } = useTranslation();

    const updateInProgress = useRef(false);

    const checkForUpdates = useCallback(async () => {
        if (updateInProgress.current) return;
        updateInProgress.current = true;
        try {
            const update = await check();
            if (update) {
                const yes = await ask("Do you want to install the new version now?", {
                    title: "New version available",
                });
                if (yes) {
                    await update.downloadAndInstall();
                    await relaunch();
                }
            } else {
                await message("No updates available");
            }
        } catch (cause) {
            const message = cause instanceof Error ? cause.message : String(cause);
            void error(message).catch(console.error);
            notifications.show({ title: t("Common.Error"), message, color: "red" });
        } finally {
            updateInProgress.current = false;
        }
    }, [t]);

    return checkForUpdates;
}

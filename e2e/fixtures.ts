import { test as base, expect, type Page } from "@playwright/test";
import type { E2EConfig } from "./tauri-mock/types";

type Fixtures = {
    /** Mock backend setup for the test: seeded files and queued dialog answers. */
    e2eConfig: E2EConfig;
    /** Reloads the page, which for the app is a restart: localStorage and the mock fs persist. */
    restartApp: () => Promise<void>;
};

export const test = base.extend<Fixtures>({
    e2eConfig: [{}, { option: true }],
    page: async ({ page, e2eConfig }, use) => {
        const pageErrors: string[] = [];
        page.on("pageerror", (error) => pageErrors.push(error.message));
        await page.addInitScript((config) => {
            window.__E2E_CONFIG__ = config;
        }, e2eConfig);
        await use(page);
        const unhandled = await page.evaluate(() => window.__E2E_UNHANDLED__ ?? []).catch(() => []);
        expect(unhandled, "Tauri commands without a mock handler").toEqual([]);
        expect(pageErrors, "uncaught page errors").toEqual([]);
    },
    restartApp: async ({ page }, use) => {
        await use(async () => {
            await page.reload();
            await expect(page.getByRole("tabpanel").first()).toBeVisible();
        });
    },
});

/** Whether the mock file system holds a file whose path ends with `suffix`. */
export async function mockFileExists(page: Page, suffix: string): Promise<boolean> {
    return page.evaluate((s) => window.__E2E_FS_PATHS__().some((path) => path.endsWith(s)), suffix);
}

export { expect };

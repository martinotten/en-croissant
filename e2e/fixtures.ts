import { mkdirSync, writeFileSync } from "node:fs";
import { test as base, expect, type Page } from "@playwright/test";
import type { E2EConfig } from "./tauri-mock/types";

/** Must match the console.warn prefix in tauri-mock/install.ts. */
const UNHANDLED_PREFIX = "[e2e] unhandled IPC: ";

type Fixtures = {
    /** Mock backend setup for the test: seeded files and queued dialog answers. */
    e2eConfig: E2EConfig;
    /**
     * Simulates closing and reopening the app: sessionStorage is cleared (a new webview session),
     * localStorage and the mock fs persist. Use it for durable state.
     */
    restartApp: () => Promise<void>;
    /** Reloads the window (the app's Reload menu item): sessionStorage persists too. */
    reloadApp: () => Promise<void>;
};

export const test = base.extend<Fixtures>({
    e2eConfig: [{}, { option: true }],
    page: async ({ page, e2eConfig, browserName }, use, testInfo) => {
        // Collected on the Playwright side so they survive reloads (restartApp): the mock's own
        // window.__E2E_UNHANDLED__ starts empty on every page load.
        const pageErrors: string[] = [];
        const unhandled: string[] = [];
        page.on("pageerror", (error) => pageErrors.push(error.message));
        page.on("console", (message) => {
            const text = message.text();
            if (text.startsWith(UNHANDLED_PREFIX))
                unhandled.push(text.slice(UNHANDLED_PREFIX.length));
        });
        await page.addInitScript((config) => {
            window.__E2E_CONFIG__ = config;
        }, e2eConfig);
        const coverage = process.env.E2E_COVERAGE === "1" && browserName === "chromium";
        if (coverage) await page.coverage.startJSCoverage({ resetOnNavigation: false });
        await use(page);
        if (coverage) await saveCoverage(page, testInfo.testId);
        expect(unhandled, "Tauri commands without a mock handler").toEqual([]);
        expect(pageErrors, "uncaught page errors").toEqual([]);
    },
    restartApp: async ({ page }, use) => {
        await use(async () => {
            await page.evaluate(() => sessionStorage.clear());
            await page.reload();
            await expect(page.getByRole("tabpanel").first()).toBeVisible();
        });
    },
    reloadApp: async ({ page }, use) => {
        await use(async () => {
            await page.reload();
            await expect(page.getByRole("tabpanel").first()).toBeVisible();
        });
    },
});

/** Raw V8 coverage of the app's own modules, converted to lcov by scripts/quality/e2e-coverage.mjs. */
async function saveCoverage(page: Page, testId: string) {
    const entries = await page.coverage.stopJSCoverage();
    const own = entries.filter((e) => new URL(e.url).pathname.startsWith("/src/"));
    mkdirSync("coverage/e2e-raw", { recursive: true });
    writeFileSync(`coverage/e2e-raw/${testId}.json`, JSON.stringify(own));
}

/** Whether the mock file system holds a file whose path ends with `suffix`. */
export function mockFileExists(page: Page, suffix: string): Promise<boolean> {
    return page.evaluate((s) => window.__E2E_FS_PATHS__().some((path) => path.endsWith(s)), suffix);
}

export { expect };

import { expect, test } from "./fixtures";
import type { Page } from "@playwright/test";

async function openPuzzlesTab(page: Page) {
    await page.goto("/");
    await page.getByRole("button", { name: "Train", exact: true }).click();
    await expect(page.getByRole("button", { name: "Settings", exact: true })).toBeVisible();
}

async function openSettings(page: Page) {
    await page.getByRole("button", { name: "Settings", exact: true }).click();
    await expect(page.getByText("Rating Range")).toBeVisible();
}

test("puzzle settings survive an app restart", async ({ page, restartApp }) => {
    await openPuzzlesTab(page);
    await openSettings(page);

    const progressive = page.getByRole("switch", { name: "Progressive" });
    const hideRating = page.getByRole("switch", { name: "Hide Rating" });

    // The settings accordion animates open; a click during the transition can be lost, so retry
    // until the switch reports the new state.
    await expect(async () => {
        await progressive.check({ timeout: 1000 });
        await hideRating.check({ timeout: 1000 });
    }).toPass();

    await restartApp();

    // Tabs are session state, so the app restarts on a new tab: open the puzzles again. The
    // settings panel is local state and starts collapsed.
    await openPuzzlesTab(page);
    await openSettings(page);
    await expect(page.getByRole("switch", { name: "Progressive" })).toBeChecked();
    await expect(page.getByRole("switch", { name: "Hide Rating" })).toBeChecked();
});

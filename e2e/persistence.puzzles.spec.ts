import { expect, test } from "./fixtures";
import type { Page } from "@playwright/test";

const SETTINGS_BUTTON = "button:has(svg.tabler-icon-settings)";

async function openPuzzlesTab(page: Page) {
    await page.goto("/");
    await page.getByRole("button", { name: "Train", exact: true }).click();
    await expect(page.locator(SETTINGS_BUTTON)).toBeVisible();
    // Clicking the tab itself persists the active tab to sessionStorage, so a restart keeps the tab.
    await page.getByRole("button", { name: "Puzzle Training" }).click();
}

async function openSettings(page: Page) {
    await page.locator(SETTINGS_BUTTON).click();
    await expect(page.getByText("Rating Range")).toBeVisible();
}

test("puzzle settings survive an app restart", async ({ page, restartApp }) => {
    await openPuzzlesTab(page);
    await openSettings(page);

    const progressive = page.getByRole("switch", { name: "Progressive" });
    const hideRating = page.getByRole("switch", { name: "Hide Rating" });

    await progressive.click();
    await hideRating.click();
    await expect(progressive).toBeChecked();
    await expect(hideRating).toBeChecked();

    await restartApp();

    // Settings panel is local state and starts collapsed after a restart.
    await openSettings(page);
    await expect(page.getByRole("switch", { name: "Progressive" })).toBeChecked();
    await expect(page.getByRole("switch", { name: "Hide Rating" })).toBeChecked();
});

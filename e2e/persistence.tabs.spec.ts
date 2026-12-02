import type { Page } from "@playwright/test";
import { expect, test } from "./fixtures";

const analysisTab = (page: Page) =>
    page.getByRole("button", { name: "Analysis Board", exact: true });
const newTab = (page: Page) => page.getByRole("button", { name: "New Tab", exact: true });
// The "+" button has no accessible name, so match it by its plus icon.
const addTabButton = (page: Page) =>
    page.getByRole("button").filter({ has: page.locator("svg.tabler-icon-plus") });

async function openAnalysisBoard(page: Page) {
    await page.goto("/");
    await expect(newTab(page)).toBeVisible();
    await page.getByRole("button", { name: "Open", exact: true }).click();
    await expect(analysisTab(page)).toBeVisible();
}

/** The active tab's panel is the only one mounted: the home cards or the analysis board. */
async function expectHomeTabActive(page: Page) {
    await expect(page.getByRole("button", { name: "Train", exact: true })).toBeVisible();
    await expect(page.getByRole("tab", { name: "Info" })).toHaveCount(0);
}

// Tabs live in sessionStorage: they survive reloading the window, not closing the app.

test("open tabs survive a reload in the same order with the same active tab", async ({
    page,
    reloadApp,
}) => {
    await openAnalysisBoard(page);
    await expect(page.getByRole("tab", { name: "Info" })).toBeVisible();

    await addTabButton(page).click();
    await expect(newTab(page)).toBeVisible();
    await expectHomeTabActive(page);

    // Tab bar order: Analysis Board first, then New Tab.
    const analysisBox = await analysisTab(page).boundingBox();
    const newTabBox = await newTab(page).boundingBox();
    expect(analysisBox!.x).toBeLessThan(newTabBox!.x);

    await reloadApp();

    await expect(analysisTab(page)).toBeVisible();
    await expect(newTab(page)).toBeVisible();
    await expectHomeTabActive(page);

    const restartedAnalysisBox = await analysisTab(page).boundingBox();
    const restartedNewTabBox = await newTab(page).boundingBox();
    expect(restartedAnalysisBox!.x).toBeLessThan(restartedNewTabBox!.x);
});

test("a closed tab stays closed after a reload", async ({ page, reloadApp }) => {
    await openAnalysisBoard(page);
    await addTabButton(page).click();
    await expect(newTab(page)).toBeVisible();

    // Close the Analysis Board tab with its close icon.
    await analysisTab(page).locator("svg.tabler-icon-x").click();
    await expect(analysisTab(page)).toHaveCount(0);
    await expectHomeTabActive(page);

    await reloadApp();

    await expect(newTab(page)).toBeVisible();
    await expect(analysisTab(page)).toHaveCount(0);
    await expectHomeTabActive(page);
});

test("an app restart starts with a single new tab", async ({ page, restartApp }) => {
    await openAnalysisBoard(page);
    await addTabButton(page).click();
    await expect(analysisTab(page)).toBeVisible();

    await restartApp();

    await expect(newTab(page)).toHaveCount(1);
    await expect(analysisTab(page)).toHaveCount(0);
    await expectHomeTabActive(page);
});

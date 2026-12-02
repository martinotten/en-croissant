import { expect, test } from "./fixtures";
import type { Page } from "@playwright/test";

async function openSettings(page: Page) {
    await page.goto("/");
    await page.locator('a[href="/settings"]').click();
    await expect(page).toHaveURL(/\/settings/);
    await expect(page.getByPlaceholder("Search")).toBeVisible();
}

async function search(page: Page, query: string) {
    await page.getByPlaceholder("Search").fill(query);
}

test("shows default settings on a fresh start", async ({ page }) => {
    await openSettings(page);

    await search(page, "Coordinates");
    await expect(page.getByRole("combobox")).toHaveValue("No");

    await search(page, "Move Notation");
    await expect(page.getByRole("combobox")).toHaveValue(/Symbols/);

    await search(page, "Theme");
    await expect(page.getByRole("radio", { name: "Dark" })).toBeChecked();
});

test("settings survive an app restart", async ({ page, restartApp }) => {
    await openSettings(page);

    // Turn telemetry off first: avoids blocked network calls on restart.
    await search(page, "Telemetry");
    await page.getByText("ON", { exact: true }).click();
    await expect(page.getByRole("switch")).not.toBeChecked();

    // Board setting: show coordinates on all squares
    await search(page, "Coordinates");
    await page.getByRole("combobox").click();
    await page.getByRole("option", { name: "On all squares" }).click();
    await expect(page.getByRole("combobox")).toHaveValue("On all squares");

    // Notation setting: letters instead of symbols
    await search(page, "Move Notation");
    await page.getByRole("combobox").click();
    await page.getByRole("option", { name: /Letters/ }).click();
    await expect(page.getByRole("combobox")).toHaveValue(/Letters/);

    // Appearance setting: light theme
    await search(page, "Theme");
    await page.getByText("Light", { exact: true }).click();
    await expect(page.getByRole("radio", { name: "Light" })).toBeChecked();

    // Reload at the home route (direct /settings reloads bypass the mock injection), then go back.
    await page.locator('a[href="/"]').click();
    await expect(page).toHaveURL(/\/$/);
    await restartApp();

    await page.locator('a[href="/settings"]').click();
    await expect(page).toHaveURL(/\/settings/);

    await search(page, "Coordinates");
    await expect(page.getByRole("combobox")).toHaveValue("On all squares");

    await search(page, "Move Notation");
    await expect(page.getByRole("combobox")).toHaveValue(/Letters/);

    await search(page, "Theme");
    await expect(page.getByRole("radio", { name: "Light" })).toBeChecked();
});

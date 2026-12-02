import { expect, test } from "./fixtures";

const TEST_DB_PATH = "/home/e2e/.local/share/org.encroissant.app/db/test.db3";

test.use({ e2eConfig: { files: { [TEST_DB_PATH]: "" } } });

test.beforeEach(async ({ page }) => {
    // Symbols would turn "Nf3" into "♘f3"; letters keeps the move list SAN readable.
    await page.addInitScript(() => localStorage.setItem("letters", '"letters"'));
});

function databaseCard(page: import("@playwright/test").Page) {
    return page.getByText("E2E Games").locator("xpath=ancestor::div[@tabindex='0']");
}

test("lists the database with its title and game count", async ({ page }) => {
    await page.goto("/databases");
    const card = databaseCard(page);
    await expect(card).toBeVisible();
    await expect(card.getByText("3", { exact: true })).toBeVisible();
});

test("opens the database and lists its games with player names", async ({ page }) => {
    await page.goto("/databases");
    await databaseCard(page).dblclick();

    await expect(page.getByRole("heading", { name: "E2E Games" })).toBeVisible();
    for (const player of [
        "Magnus Carlsen",
        "Fabiano Caruana",
        "Hikaru Nakamura",
        "Ian Nepomniachtchi",
    ]) {
        await expect(page.getByText(player).first()).toBeVisible();
    }
    await expect(page.getByText("World Championship").first()).toBeVisible();
});

test("opens a game from the list and shows its moves on a board", async ({ page }) => {
    await page.goto("/databases");
    await databaseCard(page).dblclick();
    await expect(page.getByRole("heading", { name: "E2E Games" })).toBeVisible();

    await page.getByRole("row", { name: /Ian Nepomniachtchi/ }).dblclick();

    await expect(page.locator("cg-board")).toBeVisible();
    await expect(page.getByRole("button", { name: "e4", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Nf3", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Qb6", exact: true })).toBeVisible();
});

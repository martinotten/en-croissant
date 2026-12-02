import { expect, test } from "./fixtures";

test("starts on a new tab with the home actions", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByRole("button", { name: "New Tab" })).toBeVisible();
    for (const action of ["Play", "Open", "Create", "Import", "Train"]) {
        await expect(page.getByRole("button", { name: action, exact: true })).toBeVisible();
    }
});

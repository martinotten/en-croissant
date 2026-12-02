import { expect, test } from "./fixtures";

test.use({
    e2eConfig: {
        files: { "/home/e2e/engines/stockfish": "binary" },
        dialogOpen: ["/home/e2e/engines/stockfish"],
    },
});

test("a local engine survives an app restart", async ({ page, restartApp }) => {
    await page.goto("/");
    await page.locator('a[href="/engines"]').click();
    await expect(page).toHaveURL(/\/engines/);

    await page.locator("button:has(svg.tabler-icon-plus)").click();
    await expect(page.getByRole("dialog")).toBeVisible();
    await page.getByRole("tab", { name: "Local" }).click();

    await page.getByRole("button", { name: "Binary file" }).click();

    // Config is auto-detected from the binary: the name fills in by itself.
    await expect(page.getByLabel(/Name/i)).toHaveValue("Stockfish 17");

    await page.getByRole("button", { name: "Add", exact: true }).click();
    await expect(page.getByText("Stockfish 17")).toBeVisible();

    // The atom write is fire-and-forget: wait until the mock fs actually holds engines.json.
    await expect
        .poll(() =>
            page.evaluate(() => {
                const saved = JSON.parse(localStorage.getItem("__e2e_fs__") ?? "[]") as [
                    string,
                    unknown,
                ][];
                return saved.some(([path]) => path.endsWith("engines.json"));
            }),
        )
        .toBe(true);

    await page.locator('a[href="/"]').click();
    await expect(page).toHaveURL(/\/$/);
    await restartApp();

    await page.locator('a[href="/engines"]').click();
    await expect(page).toHaveURL(/\/engines/);
    await expect(page.getByText("Stockfish 17")).toBeVisible();
});

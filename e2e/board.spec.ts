import type { Page } from "@playwright/test";
import { expect, test } from "./fixtures";

async function squarePoint(page: Page, square: string) {
    const box = await page.locator("cg-board").boundingBox();
    if (!box) throw new Error("cg-board has no bounding box");
    const file = "abcdefgh".indexOf(square[0]);
    const rank = Number(square[1]);
    const cell = box.width / 8;
    return { x: box.x + (file + 0.5) * cell, y: box.y + (8 - rank + 0.5) * cell };
}

async function playMove(page: Page, from: string, to: string) {
    const a = await squarePoint(page, from);
    const b = await squarePoint(page, to);
    await page.mouse.click(a.x, a.y);
    await page.mouse.click(b.x, b.y);
    // Wait until the board shows the move before the next click; under load a click sent while
    // the previous move is still animating can be lost.
    await expect.poll(() => lastMoveSquares(page)).toEqual([from, to].sort());
}

async function lastMoveSquares(page: Page): Promise<string[]> {
    const box = await page.locator("cg-board").boundingBox();
    if (!box) throw new Error("cg-board has no bounding box");
    const cell = box.width / 8;
    const els = page.locator("cg-board square.last-move");
    const out: string[] = [];
    for (let i = 0; i < (await els.count()); i++) {
        const b = await els.nth(i).boundingBox();
        if (!b) continue;
        const file = Math.floor((b.x - box.x) / cell);
        const rank = 8 - Math.floor((b.y - box.y) / cell);
        out.push("abcdefgh"[file] + rank);
    }
    return out.sort();
}

async function openAnalysisBoard(page: Page) {
    await page.goto("/");
    const card = page.getByText("Analysis Board", { exact: true }).first();
    await card.scrollIntoViewIfNeeded();
    await page.getByRole("button", { name: "Open", exact: true }).first().click();
    await expect(page.locator("cg-board")).toBeVisible();
}

test.beforeEach(async ({ page }) => {
    // Symbols would turn "Nf3" into "♘f3"; letters keeps the SAN readable.
    await page.addInitScript(() => localStorage.setItem("letters", '"letters"'));
});

test("plays 1. e4 e5 2. Nf3 on the analysis board", async ({ page }) => {
    await openAnalysisBoard(page);

    await playMove(page, "e2", "e4");
    await expect(page.getByText("e4", { exact: true })).toBeVisible();

    await playMove(page, "e7", "e5");
    await expect(page.getByText("e5", { exact: true })).toBeVisible();

    await playMove(page, "g1", "f3");
    await expect(page.getByText("Nf3", { exact: true })).toBeVisible();

    expect(await lastMoveSquares(page)).toEqual(["f3", "g1"]);
});

test("walks back and forward through moves with the arrow keys", async ({ page }) => {
    await openAnalysisBoard(page);

    await playMove(page, "e2", "e4");
    await playMove(page, "e7", "e5");
    await playMove(page, "g1", "f3");
    await expect(page.getByText("Nf3", { exact: true })).toBeVisible();

    await page.keyboard.press("ArrowLeft");
    await expect.poll(() => lastMoveSquares(page)).toEqual(["e5", "e7"]);

    await page.keyboard.press("ArrowRight");
    await expect.poll(() => lastMoveSquares(page)).toEqual(["f3", "g1"]);
});

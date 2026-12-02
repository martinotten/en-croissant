import type { Page } from "@playwright/test";
import { expect, test } from "./fixtures";

// The first Event header has a "]" inside its quoted value: the mock lexer must not end the
// header there (it used to loop forever on the leftover bracket).
const PGN = `[Event "Test [Rapid] ] Event"]
[White "Alice"]
[Black "Bob"]
[Result "1-0"]

1. e4 e5 2. Nf3 Nc6 3. Bb5 a6 4. Ba4 Nf6 5. O-O Be7 6. Re1 b5 1-0

[Event "Test Event 2"]
[White "Carol"]
[Black "Dave"]
[Result "0-1"]

1. d4 d5 2. c4 e6 3. Nc3 Nf6 4. Bg5 Be7 5. e3 O-O 6. Nf3 0-1
`;

test.use({
    e2eConfig: {
        files: { "/home/e2e/Documents/games.pgn": PGN },
        dialogOpen: ["/home/e2e/Documents/games.pgn"],
    },
});

test.beforeEach(async ({ page }) => {
    // Letters instead of chess glyphs so SAN is readable.
    await page.addInitScript(() => localStorage.setItem("letters", '"letters"'));
});

async function openPgnViaHotkey(page: Page) {
    await page.goto("/");
    // goto() resolves before React has mounted RootLayout and registered its hotkeys.
    await expect(page.getByRole("button", { name: "Import", exact: true })).toBeVisible();
    await page.keyboard.press("Control+o");
    await expect(page.getByText("Alice - Bob").first()).toBeVisible();
}

test("opens a PGN file and shows its first game, then switches to the second", async ({ page }) => {
    await openPgnViaHotkey(page);

    // Tab named after the game, players and moves of game 1.
    await expect(page.getByRole("button", { name: "Alice - Bob" })).toBeVisible();
    await expect(page.getByText("Alice", { exact: true }).first()).toBeVisible();
    await expect(page.getByText("Bob", { exact: true }).first()).toBeVisible();
    await expect(page.getByText("e4", { exact: true }).first()).toBeVisible();
    await expect(page.getByText("b5", { exact: true }).first()).toBeVisible();

    // Switch to game 2 via the game selector.
    await page.getByText(/^1\./).first().click();
    await expect(page.getByText("Carol - Dave")).toBeVisible();
    await page.getByText("Carol - Dave").click();

    await expect(page.getByText("Carol", { exact: true }).first()).toBeVisible();
    await expect(page.getByText("Dave", { exact: true }).first()).toBeVisible();
    await expect(page.getByText("d4", { exact: true }).first()).toBeVisible();
    await expect(page.getByText("Nf3", { exact: true }).first()).toBeVisible();
});

test("records the opened file under Recent Files after restart", async ({ page, restartApp }) => {
    await openPgnViaHotkey(page);

    await restartApp();

    // Tabs are session state, so the restarted app shows a new tab with Recent Files.
    // Scope to the home panel, so a tab with the same label can never satisfy the check.
    const home = page.getByRole("tabpanel");
    await expect(home.getByText("Recent Files")).toBeVisible();
    await expect(home.getByRole("button", { name: /^Alice - Bob/ })).toBeVisible();
});

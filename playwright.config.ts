import { defineConfig, devices } from "@playwright/test";

// UI-driven E2E tests against the Vite frontend with Tauri IPC mocked (see e2e/README.md).
export default defineConfig({
    testDir: "./e2e",
    fullyParallel: true,
    forbidOnly: !!process.env.CI,
    retries: process.env.CI ? 1 : 0,
    reporter: process.env.CI ? [["github"], ["html", { open: "never" }]] : "list",
    use: {
        baseURL: "http://localhost:1430",
        trace: "retain-on-failure",
        viewport: { width: 1400, height: 900 },
    },
    projects: [
        // WebKit is closest to the macOS/Linux webviews (WKWebView, webkit2gtk); Chromium matches WebView2.
        {
            name: "webkit",
            use: { ...devices["Desktop Safari"], viewport: { width: 1400, height: 900 } },
        },
        {
            name: "chromium",
            use: { ...devices["Desktop Chrome"], viewport: { width: 1400, height: 900 } },
        },
    ],
    webServer: {
        command: "pnpm exec vite --config vite.e2e.config.ts",
        url: "http://localhost:1430",
        reuseExistingServer: !process.env.CI,
        timeout: 60_000,
    },
});

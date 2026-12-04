import { defineConfig, mergeConfig, type Plugin } from "vite";
import base from "./vite.config";

// Serves the app with Tauri IPC mocked (see e2e/README.md). Production code is unchanged:
// the mock is injected into index.html ahead of the app entry.
const injectTauriMock: Plugin = {
    name: "e2e-inject-tauri-mock",
    // Prepend to <head> so it runs before the app's module script on every route. (Matching the
    // app's script tag fails on deep routes like /settings, where Vite has rewritten its src.)
    transformIndexHtml: () => [
        {
            tag: "script",
            attrs: { type: "module", src: "/e2e/tauri-mock/install.ts" },
            injectTo: "head-prepend",
        },
    ],
};

export default mergeConfig(
    base,
    defineConfig({
        plugins: [injectTauriMock],
        server: { port: 1430, strictPort: true, hmr: false },
        // The dep scanner reads the raw index.html, so it never sees the injected mock. Without this,
        // a cold dep cache discovers @tauri-apps/api/mocks on the first page load, re-optimizes and
        // reloads every open page mid-test (parallel WebKit specs then time out).
        optimizeDeps: { entries: ["index.html", "e2e/tauri-mock/install.ts"] },
    }),
);

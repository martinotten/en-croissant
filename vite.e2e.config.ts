import { defineConfig, mergeConfig, type Plugin } from "vite";
import base from "./vite.config";

// Serves the app with Tauri IPC mocked (see e2e/README.md). Production code is unchanged:
// the mock is injected into index.html ahead of the app entry.
const injectTauriMock: Plugin = {
    name: "e2e-inject-tauri-mock",
    transformIndexHtml(html) {
        return html.replace(
            '<script type="module" src="./src/index.tsx"></script>',
            '<script type="module" src="/e2e/tauri-mock/install.ts"></script>\n    <script type="module" src="./src/index.tsx"></script>',
        );
    },
};

export default mergeConfig(
    base,
    defineConfig({
        plugins: [injectTauriMock],
        server: { port: 1430, strictPort: true, hmr: false },
    }),
);

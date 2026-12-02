/// <reference types="vitest/config" />
import { resolve } from "node:path";
import react from "@vitejs/plugin-react";
import { tanstackRouter } from "@tanstack/router-plugin/vite";
import { defineConfig } from "vite";
import { configDefaults } from "vitest/config";
import * as os from "node:os";

const isDebug = !!process.env.TAURI_ENV_DEBUG;
const host = process.env.TAURI_DEV_HOST;

// https://vitejs.dev/config/
export default defineConfig({
    plugins: [
        tanstackRouter({
            target: "react",
        }),
        react({ compiler: true }),
    ],
    server: {
        port: 1420,
        strictPort: true,
        host: host || false,
        hmr: host
            ? {
                  protocol: "ws",
                  host,
                  port: 1421,
              }
            : undefined,
        watch: {
            ignored: ["**/src-tauri/**"],
        },
    },
    build: {
        minify: isDebug ? false : "esbuild",
        sourcemap: isDebug ? "inline" : false,
        target: process.env.TAURI_ENV_PLATFORM == "windows" ? "chrome105" : "safari13",
    },
    resolve: {
        alias: {
            "@": resolve(import.meta.dirname, "./src"),
        },
    },
    test: {
        environment: "jsdom",
        exclude: [...configDefaults.exclude, ".worktrees/**", "e2e/**"],
        coverage: {
            provider: "v8",
            reporter: ["text", "json-summary"],
            // `include` also pulls in files no test imports, so untested modules count.
            include: ["src/**/*.{ts,tsx}"],
            exclude: [
                "src/bindings/**",
                "src/**/*.test.{ts,tsx}",
                "src/**/tests/**",
                "src/routeTree.gen.ts",
                "src/vite-env.d.ts",
            ],
            // Two gates: the logic layer is held to a high bar, the React UI layer is
            // tracked but not yet gated at that level.
            thresholds: {
                "src/{utils,domain,application,state,adapters,presentation}/**": {
                    statements: 95,
                    branches: 95,
                    functions: 95,
                    lines: 95,
                },
                // Placeholder floor: the React UI has no tests yet, so this only guards
                // against a regression that wipes out the little coverage it has.
                "src/{components,routes,hooks,chessground,styles,translation}/**": {
                    statements: 1,
                    branches: 1,
                    functions: 1,
                    lines: 1,
                },
                // Thresholds of 0 only keep these two entry files out of the
                // other two groups; they carry no assertions of their own yet.
                "src/{App.tsx,index.tsx}": {
                    statements: 0,
                    branches: 0,
                    functions: 0,
                    lines: 0,
                },
            },
        },
    },
    define: {
        "import.meta.env.VITE_PLATFORM": JSON.stringify(os.platform()),
    },
});

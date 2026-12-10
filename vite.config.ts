/// <reference types="vitest/config" />
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import react from "@vitejs/plugin-react";
import { tanstackRouter } from "@tanstack/router-plugin/vite";
import { defineConfig } from "vite";
import { configDefaults } from "vitest/config";
import * as os from "node:os";

// The coverage gates live in a JSON file so scripts/coverage.mjs can raise them.
const coverageThresholds = JSON.parse(
    readFileSync(resolve(import.meta.dirname, "coverage-thresholds.json"), "utf8"),
);

const isDebug = !!process.env.TAURI_ENV_DEBUG;
const host = process.env.TAURI_DEV_HOST;

// https://vitejs.dev/config/
export default defineConfig({
    plugins: [
        tanstackRouter({
            target: "react",
            // Specs under src/routes are tests, not routes (see src/routes/tests/).
            routeFileIgnorePattern: "\\.test\\.[jt]sx?$",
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
        restoreMocks: true,
        exclude: [...configDefaults.exclude, ".worktrees/**", "e2e/**", ".stryker-tmp/**"],
        coverage: {
            provider: "v8",
            // lcov feeds repowise and other tools (see scripts/coverage.mjs).
            reporter: ["text", "json-summary", "lcovonly"],
            // `include` also pulls in files no test imports, so untested modules count.
            include: ["src/**/*.{ts,tsx}"],
            exclude: [
                "src/bindings/**",
                "src/**/*.test.{ts,tsx}",
                "src/**/tests/**",
                "src/routeTree.gen.ts",
                "src/vite-env.d.ts",
            ],
            // Two gates (coverage-thresholds.json): the logic layer is held at its
            // target; the React UI layer at exactly its current coverage, with no
            // headroom. `pnpm coverage:update` raises the UI floor as tests are
            // added, up to the logic layer's target.
            thresholds: {
                "src/{utils,domain,application,state,adapters,presentation}/**":
                    coverageThresholds.logic,
                "src/{components,routes,hooks,chessground,styles,translation}/**":
                    coverageThresholds.ui,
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

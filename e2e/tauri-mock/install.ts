// Loaded before the app entry by vite.e2e.config.ts. Replaces Tauri's IPC with an in-browser
// backend so Playwright can drive the real frontend without the Rust app.
//
// - Files live in an in-memory file system saved to localStorage, so a page reload behaves like
//   an app restart (localStorage itself is what the app persists most settings to).
// - Specs seed files and dialog answers through `window.__E2E_CONFIG__` (see e2e/fixtures.ts).
// - Commands without a handler are recorded in `window.__E2E_UNHANDLED__`; the fixture fails the
//   test on them, so new IPC shows up instead of silently returning null.
import { mockIPC, mockWindows } from "@tauri-apps/api/mocks";
import { handleAppCommand } from "./commands";
import { createFs } from "./fs";
import type { E2EConfig } from "./types";

declare global {
    interface Window {
        __E2E_CONFIG__?: E2EConfig;
        __E2E_UNHANDLED__: string[];
        __E2E_CALLS__: string[];
        __E2E_FS_PATHS__: () => string[];
    }
}

const config: E2EConfig = window.__E2E_CONFIG__ ?? {};
window.__E2E_UNHANDLED__ = [];
window.__E2E_CALLS__ = [];

Object.assign(window, {
    __TAURI_OS_PLUGIN_INTERNALS__: {
        platform: "linux",
        os_type: "linux",
        family: "unix",
        arch: "x86_64",
        version: "6.0.0",
        eol: "\n",
        exe_extension: "",
    },
});

const fs = createFs(config.files ?? {});
window.__E2E_FS_PATHS__ = fs.paths;
const dialogAnswers = [...(config.dialogOpen ?? [])];

// BaseDirectory numbers from @tauri-apps/api/path.
const BASE_DIRS: Record<number, string> = {
    6: "/home/e2e/Documents",
    14: "/home/e2e/.local/share/org.encroissant.app",
};
let nextRid = 1;

type Payload = Record<string, unknown> | undefined;

function handle(cmd: string, args: Payload): unknown {
    const a = (args ?? {}) as Record<string, any>;
    const [plugin, name] = cmd.startsWith("plugin:") ? cmd.slice(7).split("|") : ["", cmd];
    switch (plugin) {
        case "fs":
            return fs.handle(name, a);
        case "path":
            if (name === "resolve_directory")
                return BASE_DIRS[a.directory] ?? `/home/e2e/dir${a.directory}`;
            if (name === "resolve") return (a.paths as string[]).join("/").replace(/\/+/g, "/");
            if (name === "join") return (a.paths as string[]).join("/").replace(/\/+/g, "/");
            if (name === "basename") return String(a.path).split("/").pop();
            if (name === "dirname") return String(a.path).split("/").slice(0, -1).join("/");
            if (name === "extname") return String(a.path).split(".").pop();
            break;
        case "app":
            if (name === "version") return "0.0.0-e2e";
            if (name === "tauri_version") return "2.0.0";
            if (name === "name") return "En Croissant";
            break;
        case "log":
            return null;
        case "updater":
            if (name === "check") return null;
            break;
        case "http":
            // Empty engine list; the Download tab only lists default engines.
            if (name === "fetch") return 1;
            if (name === "fetch_send")
                return {
                    status: 200,
                    statusText: "OK",
                    url: "https://www.encroissant.org/engines",
                    headers: {},
                    rid: "1",
                };
            if (name === "fetch_read_body") return [...new TextEncoder().encode("[]"), 1];
            if (name === "fetch_cancel" || name === "fetch_cancel_body") return null;
            break;
        case "cli":
            if (name === "cli_matches") return { args: {}, subcommand: null };
            break;
        case "deep-link":
            if (name === "get_current") return null;
            break;
        case "menu":
            if (name === "new") return [nextRid++, a.options?.id ?? ""];
            return null;
        case "window":
        case "webview":
            if (name.startsWith("is_")) return false;
            return null;
        case "dialog":
            if (name === "open" || name === "save") {
                if (dialogAnswers.length === 0)
                    throw new Error(`e2e: no dialog answer queued for ${cmd}`);
                return dialogAnswers.shift();
            }
            if (name === "ask" || name === "confirm") return true;
            if (name === "message") return "Ok";
            break;
        case "opener":
        case "process":
            return null;
        case "":
            return handleAppCommand(name, a, fs);
    }
    return undefined;
}

mockWindows("main");
mockIPC(
    (cmd, args) => {
        window.__E2E_CALLS__.push(cmd);
        const result = handle(cmd, args as Payload);
        if (result === undefined) {
            window.__E2E_UNHANDLED__.push(cmd);
            console.warn(`[e2e] unhandled IPC: ${cmd} ${JSON.stringify(args ?? {}).slice(0, 200)}`);
            return null;
        }
        return result;
    },
    { shouldMockEvents: true },
);

// mockIPC drops invoke's third argument, but writeTextFile/writeFile send the path in its headers.
const internals = (window as any).__TAURI_INTERNALS__;
const mockedInvoke = internals.invoke;
internals.invoke = async (
    cmd: string,
    args: unknown,
    options?: { headers?: Record<string, string> },
) => {
    if (
        (cmd === "plugin:fs|write_text_file" || cmd === "plugin:fs|write_file") &&
        options?.headers
    ) {
        window.__E2E_CALLS__.push(cmd);
        const path = decodeURIComponent(options.headers.path);
        const opts = options.headers.options ? JSON.parse(options.headers.options) : undefined;
        return fs.writeBytes(path, args as Uint8Array, opts?.append === true);
    }
    return mockedInvoke(cmd, args, options);
};

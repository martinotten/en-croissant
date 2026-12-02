import { getVersion } from "@tauri-apps/api/app";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/app", () => ({ getVersion: vi.fn<typeof getVersion>() }));

const version = vi.mocked(getVersion);

beforeEach(() => {
    vi.resetModules();
    vi.clearAllMocks();
});

afterEach(() => {
    vi.resetModules();
});

async function loadHttp() {
    return import("../http");
}

describe("apiHeaders", () => {
    it("uses the bare application name before the version is known", async () => {
        const { apiHeaders } = await loadHttp();
        expect(apiHeaders()).toEqual({ "User-Agent": "EnCroissant" });
    });

    it("appends additional headers", async () => {
        const { apiHeaders } = await loadHttp();
        expect(apiHeaders({ Accept: "application/json" })).toEqual({
            "User-Agent": "EnCroissant",
            Accept: "application/json",
        });
    });

    it("lets additional headers replace the user agent", async () => {
        const { apiHeaders } = await loadHttp();
        expect(apiHeaders({ "User-Agent": "custom" })["User-Agent"]).toBe("custom");
    });
});

describe("initUserAgent", () => {
    it("includes the application version once it is known", async () => {
        version.mockResolvedValue("1.2.3");
        const { apiHeaders, initUserAgent } = await loadHttp();

        await initUserAgent();

        expect(apiHeaders()["User-Agent"]).toBe(
            "EnCroissant/1.2.3 (https://github.com/franciscoBSalgueiro/en-croissant)",
        );
    });

    it("falls back to the bare name when the version cannot be read", async () => {
        version.mockRejectedValue(new Error("no tauri"));
        const { apiHeaders, initUserAgent } = await loadHttp();

        await initUserAgent();

        expect(apiHeaders()["User-Agent"]).toBe(
            "EnCroissant (https://github.com/franciscoBSalgueiro/en-croissant)",
        );
    });
});

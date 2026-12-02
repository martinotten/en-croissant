import { fetch } from "@tauri-apps/plugin-http";
import { error } from "@tauri-apps/plugin-log";
import { expect, it, vi } from "vitest";
import { tauriNetworkHttp, tauriNetworkLog } from "./networkHttp";

vi.mock("@tauri-apps/plugin-http", () => ({ fetch: vi.fn<typeof fetch>() }));
vi.mock("@tauri-apps/plugin-log", () => ({ error: vi.fn<typeof error>() }));

it("fetches a url with the given headers", async () => {
    const response = { status: 200 } as Response;
    vi.mocked(fetch).mockResolvedValue(response);

    await expect(tauriNetworkHttp.get("https://example.com", { a: "b" })).resolves.toBe(response);
    expect(fetch).toHaveBeenCalledExactlyOnceWith("https://example.com", {
        method: "GET",
        headers: { a: "b" },
    });
});

it("logs errors through the tauri log plugin", () => {
    tauriNetworkLog.error("boom");

    expect(error).toHaveBeenCalledExactlyOnceWith("boom");
});

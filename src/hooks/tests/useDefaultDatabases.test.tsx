import { SWRConfig } from "swr";
import { beforeEach, expect, test, vi } from "vitest";
import { useDefaultDatabases } from "@/hooks/useDefaultDatabases";
import { renderHook, waitFor } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  fetch: vi.fn<(url: string, init: unknown) => Promise<unknown>>(),
}));

vi.mock("@tauri-apps/plugin-http", () => ({ fetch: mocks.fetch }));

function jsonResponse(body: unknown, ok = true) {
  return { ok, json: async () => body };
}

// Fresh SWR cache per test: the hook keys on a constant string.
function wrapper({ children }: { children: React.ReactNode }) {
  return (
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
  );
}

beforeEach(() => {
  mocks.fetch.mockReset();
});

test("does not fetch while the dialog is closed", async () => {
  const { result } = renderHook(() => useDefaultDatabases(false), { wrapper });

  await waitFor(() => expect(result.current.isLoading).toBe(false));
  expect(mocks.fetch).not.toHaveBeenCalled();
  expect(result.current.defaultDatabases).toBeUndefined();
});

test("fetches the catalogue once the dialog opens", async () => {
  const databases = [{ type: "success", filename: "games.duckdb" }];
  mocks.fetch.mockResolvedValue(jsonResponse(databases));

  const { result } = renderHook(() => useDefaultDatabases(true), { wrapper });

  await waitFor(() => expect(result.current.defaultDatabases).toEqual(databases));
  expect(mocks.fetch).toHaveBeenCalledWith("https://www.encroissant.org/databases", {
    method: "GET",
  });
  expect(result.current.isLoading).toBe(false);
  expect(result.current.error).toBeUndefined();
});

test("reports an error for a failed response", async () => {
  mocks.fetch.mockResolvedValue(jsonResponse(null, false));

  const { result } = renderHook(() => useDefaultDatabases(true), { wrapper });

  await waitFor(() => expect(result.current.error).toBeInstanceOf(Error));
  expect((result.current.error as Error).message).toBe("Failed to fetch databases");
});

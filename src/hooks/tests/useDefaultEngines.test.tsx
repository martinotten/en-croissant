import { SWRConfig } from "swr";
import { beforeEach, expect, test, vi } from "vitest";
import { useDefaultEngines } from "@/hooks/useDefaultEngines";
import { renderHook, waitFor } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  fetch: vi.fn<(url: string, init: unknown) => Promise<unknown>>(),
  isBmi2Compatible: vi.fn<() => Promise<boolean>>(),
}));

vi.mock("@tauri-apps/plugin-http", () => ({ fetch: mocks.fetch }));
vi.mock("@/adapters/tauri/engineCompatibility", () => ({
  isBmi2Compatible: mocks.isBmi2Compatible,
}));

function jsonResponse(body: unknown, ok = true) {
  return { ok, json: async () => body };
}

function wrapper({ children }: { children: React.ReactNode }) {
  return (
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
  );
}

beforeEach(() => {
  mocks.fetch.mockReset();
  mocks.isBmi2Compatible.mockReset().mockResolvedValue(true);
});

test("does not fetch while the dialog is closed", async () => {
  const { result } = renderHook(() => useDefaultEngines("linux", false), { wrapper });

  await waitFor(() => expect(result.current.isLoading).toBe(false));
  expect(mocks.fetch).not.toHaveBeenCalled();
});

test("does not fetch without a known platform", async () => {
  const { result } = renderHook(() => useDefaultEngines(undefined, true), { wrapper });

  await waitFor(() => expect(result.current.isLoading).toBe(false));
  expect(mocks.fetch).not.toHaveBeenCalled();
});

test("keeps only the engines for the current platform and cpu", async () => {
  mocks.fetch.mockResolvedValue(
    jsonResponse([
      { name: "stockfish", os: "linux", bmi2: true },
      { name: "stockfish", os: "linux", bmi2: false },
      { name: "stockfish", os: "windows", bmi2: true },
    ]),
  );

  const { result } = renderHook(() => useDefaultEngines("linux", true), { wrapper });

  await waitFor(() => expect(result.current.defaultEngines).toHaveLength(1));
  expect(result.current.defaultEngines[0]).toMatchObject({ os: "linux", bmi2: true });
  expect(mocks.fetch).toHaveBeenCalledWith(
    "https://www.encroissant.org/engines?os=linux&bmi2=true",
    { method: "GET" },
  );
});

test("asks for non-bmi2 builds when the cpu cannot run them", async () => {
  mocks.isBmi2Compatible.mockResolvedValue(false);
  mocks.fetch.mockResolvedValue(
    jsonResponse([
      { name: "stockfish", os: "macos", bmi2: true },
      { name: "stockfish", os: "macos", bmi2: false },
    ]),
  );

  const { result } = renderHook(() => useDefaultEngines("macos", true), { wrapper });

  await waitFor(() => expect(result.current.defaultEngines).toHaveLength(1));
  expect(mocks.fetch).toHaveBeenCalledWith(
    "https://www.encroissant.org/engines?os=macos&bmi2=false",
    { method: "GET" },
  );
});

test("reports an error for a failed response", async () => {
  mocks.fetch.mockResolvedValue(jsonResponse(null, false));

  const { result } = renderHook(() => useDefaultEngines("linux", true), { wrapper });

  await waitFor(() => expect(result.current.error).toBeInstanceOf(Error));
  expect((result.current.error as Error).message).toBe("Failed to fetch engines");
});

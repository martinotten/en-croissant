import { SWRConfig } from "swr";
import { beforeEach, expect, test, vi } from "vitest";
import { usePlatform } from "@/hooks/usePlatform";
import { renderHook, waitFor } from "@/tests/harness";

const mocks = vi.hoisted(() => ({ platform: vi.fn<() => Promise<string>>() }));

vi.mock("@tauri-apps/plugin-os", () => ({ platform: mocks.platform }));

const platformMock = mocks.platform;

// A fresh cache per test keeps SWR from reusing another test's "os" entry.
function wrapper({ children }: { children: React.ReactNode }) {
  return (
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
  );
}

beforeEach(() => {
  platformMock.mockReset();
});

test("reports the platform once it resolves", async () => {
  platformMock.mockResolvedValue("linux");

  const { result } = renderHook(() => usePlatform(), { wrapper });

  await waitFor(() => expect(result.current.os).toBe("linux"));
  expect(result.current.isLoading).toBe(false);
  expect(result.current.error).toBeUndefined();
  expect(platformMock).toHaveBeenCalledTimes(1);
});

test("surfaces the SWR error when the platform call fails", async () => {
  platformMock.mockRejectedValue(new Error("no os plugin"));

  const { result } = renderHook(() => usePlatform(), { wrapper });

  await waitFor(() => expect(result.current.error).toBeInstanceOf(Error));
  expect(result.current.os).toBeUndefined();
});

test("spreads the SWR result onto the returned object", async () => {
  platformMock.mockResolvedValue("macos");

  const { result } = renderHook(() => usePlatform(), { wrapper });

  await waitFor(() => expect(result.current.data).toBe("macos"));
  expect(result.current.mutate).toBeTypeOf("function");
});

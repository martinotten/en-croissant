import { beforeEach, expect, test, vi } from "vitest";
import { useProgress } from "@/hooks/useProgress";
import { act, flush, renderHook } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  getProgress: vi.fn<(id: string) => Promise<unknown>>(),
  clearProgress: vi.fn<(id: string) => Promise<void>>(),
  listen: vi.fn<(handler: (event: { payload: unknown }) => void) => Promise<() => void>>(),
}));

vi.mock("@/bindings", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/bindings")>();
  return {
    ...actual,
    commands: {
      ...actual.commands,
      getProgress: mocks.getProgress,
      clearProgress: mocks.clearProgress,
    },
    events: {
      ...actual.events,
      progressEvent: { listen: mocks.listen },
    },
  };
});

// Mutable so the "id change" test can rerender the same hook with a new id.
let id = "dl-1";

beforeEach(() => {
  id = "dl-1";
  mocks.getProgress.mockReset().mockResolvedValue(null);
  mocks.clearProgress.mockReset().mockResolvedValue(undefined);
  mocks.listen.mockReset().mockResolvedValue(() => {});
});

test("reports an idle state while nothing is running", async () => {
  const { result } = renderHook(() => useProgress("dl-1"));

  await flush();

  expect(result.current.item).toBeNull();
  expect(result.current.progress).toBe(0);
  expect(result.current.finished).toBe(false);
  expect(result.current.isActive).toBe(false);
});

test("picks up progress that is already running", async () => {
  mocks.getProgress.mockResolvedValue({ id: "dl-1", progress: 40, finished: false });

  const { result } = renderHook(() => useProgress("dl-1"));

  await flush();

  expect(result.current.progress).toBe(40);
  expect(result.current.isActive).toBe(true);
  expect(result.current.finished).toBe(false);
});

test("ignores events for another id", async () => {
  const { result } = renderHook(() => useProgress("dl-1"));
  await flush();

  const handler = mocks.listen.mock.calls[0][0];
  act(() => handler({ payload: { id: "dl-2", progress: 90, finished: false } }));

  expect(result.current.item).toBeNull();
});

test("tracks progress events and finishes", async () => {
  const { result } = renderHook(() => useProgress("dl-1"));
  await flush();

  const handler = mocks.listen.mock.calls[0][0];
  act(() => handler({ payload: { id: "dl-1", progress: 60, finished: false } }));

  expect(result.current.progress).toBe(60);
  expect(result.current.isActive).toBe(true);

  act(() => handler({ payload: { id: "dl-1", progress: 100, finished: true } }));

  expect(result.current.progress).toBe(100);
  expect(result.current.isActive).toBe(false);
  expect(result.current.finished).toBe(true);
});

test("clear removes the progress and tells the backend", async () => {
  mocks.getProgress.mockResolvedValue({ id: "dl-1", progress: 40, finished: false });
  const { result } = renderHook(() => useProgress("dl-1"));
  await flush();

  await act(async () => {
    await result.current.clear();
  });

  expect(mocks.clearProgress).toHaveBeenCalledWith("dl-1");
  expect(result.current.item).toBeNull();
  expect(result.current.progress).toBe(0);
});

test("unsubscribes on unmount", async () => {
  const unlisten = vi.fn<() => void>();
  mocks.listen.mockResolvedValue(unlisten);

  const { unmount } = renderHook(() => useProgress("dl-1"));
  await flush();

  unmount();
  await flush();

  expect(unlisten).toHaveBeenCalled();
});

test("re-reads the progress when the id changes", async () => {
  mocks.getProgress.mockResolvedValueOnce({ id: "dl-1", progress: 10, finished: false });
  mocks.getProgress.mockResolvedValueOnce({ id: "dl-2", progress: 70, finished: false });

  const { result, rerender } = renderHook(() => useProgress(id));
  await flush();
  expect(result.current.progress).toBe(10);

  id = "dl-2";
  rerender();
  await flush();

  expect(result.current.progress).toBe(70);
});

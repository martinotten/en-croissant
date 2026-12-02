import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { useThrottledEffect } from "@/hooks/useThrottledEffect";
import { advance, renderHook } from "@/tests/harness";

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

test("runs the callback only once the delay has elapsed", async () => {
  const callback = vi.fn<() => void>();

  renderHook(() => useThrottledEffect(callback, 200, []));

  await advance(199);
  expect(callback).not.toHaveBeenCalled();

  await advance(1);
  expect(callback).toHaveBeenCalledTimes(1);
});

test("restarts the timer when a dependency changes", async () => {
  const callback = vi.fn<() => void>();
  let dep = 1;
  const { rerender } = renderHook(() => useThrottledEffect(callback, 100, [dep]));

  await advance(80);
  dep = 2;
  rerender();

  await advance(80);
  expect(callback).not.toHaveBeenCalled();

  await advance(20);
  expect(callback).toHaveBeenCalledTimes(1);
});

test("cancels a pending call on unmount", async () => {
  const callback = vi.fn<() => void>();
  const { unmount } = renderHook(() => useThrottledEffect(callback, 100, []));

  unmount();
  await advance(500);

  expect(callback).not.toHaveBeenCalled();
});

test("restarts the timer when the delay changes", async () => {
  const callback = vi.fn<() => void>();
  let delay = 100;
  const { rerender } = renderHook(() => useThrottledEffect(callback, delay, []));

  await advance(90);
  delay = 300;
  rerender();
  await advance(200);

  expect(callback).not.toHaveBeenCalled();

  await advance(100);
  expect(callback).toHaveBeenCalledTimes(1);
});

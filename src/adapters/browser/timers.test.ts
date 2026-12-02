import { afterEach, expect, it, vi } from "vitest";
import { browserTimerPort } from "./timers";

afterEach(() => {
    vi.useRealTimers();
});

it("runs the callback after the given delay", () => {
    vi.useFakeTimers();
    const callback = vi.fn<() => void>();

    const handle = browserTimerPort.set(1000, callback);
    expect(callback).not.toHaveBeenCalled();

    vi.advanceTimersByTime(1000);
    expect(callback).toHaveBeenCalledOnce();

    browserTimerPort.clear(handle);
});

it("does not run a cleared callback", () => {
    vi.useFakeTimers();
    const callback = vi.fn<() => void>();

    const handle = browserTimerPort.set(1000, callback);
    browserTimerPort.clear(handle);
    vi.advanceTimersByTime(5000);

    expect(callback).not.toHaveBeenCalled();
});

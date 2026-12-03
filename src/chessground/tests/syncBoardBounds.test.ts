import { expect, test, vi } from "vitest";
import type { Api } from "@lichess-org/chessground/api";
import { syncBoardBounds } from "@/chessground/syncBoardBounds";

function makeApi({ draggable = false, drawable = false } = {}) {
    const clear = vi.fn<() => void>();
    const api = {
        state: {
            dom: { bounds: { clear } },
            draggable: { current: draggable ? {} : undefined },
            drawable: { current: drawable ? {} : undefined },
        },
    } as unknown as Api;
    return { api, clear };
}

test("clears the cached bounds on pointer down inside the board", () => {
    const { api, clear } = makeApi();
    const element = document.createElement("div");

    const stop = syncBoardBounds(element, api);
    element.dispatchEvent(new MouseEvent("mousedown"));
    element.dispatchEvent(new Event("touchstart"));
    stop();

    expect(clear).toHaveBeenCalledTimes(2);
});

test("only refreshes during a drag or a drawing gesture", () => {
    const idle = makeApi();
    const element = document.createElement("div");
    const stopIdle = syncBoardBounds(element, idle.api);
    document.dispatchEvent(new MouseEvent("mousemove"));
    document.dispatchEvent(new Event("touchmove"));
    document.dispatchEvent(new MouseEvent("mouseup"));
    document.dispatchEvent(new Event("touchend"));
    expect(idle.clear).not.toHaveBeenCalled();

    const dragging = makeApi({ draggable: true });
    const stopDragging = syncBoardBounds(element, dragging.api);
    document.dispatchEvent(new MouseEvent("mousemove"));
    expect(dragging.clear).toHaveBeenCalledTimes(1);

    const drawing = makeApi({ drawable: true });
    const stopDrawing = syncBoardBounds(element, drawing.api);
    document.dispatchEvent(new Event("touchmove"));
    expect(drawing.clear).toHaveBeenCalledTimes(1);

    stopIdle();
    stopDragging();
    stopDrawing();
});

test("removes every listener on cleanup", () => {
    const { api, clear } = makeApi({ draggable: true });
    const element = document.createElement("div");
    const stop = syncBoardBounds(element, api);

    stop();

    element.dispatchEvent(new MouseEvent("mousedown"));
    document.dispatchEvent(new MouseEvent("mousemove"));

    expect(clear).not.toHaveBeenCalled();
});

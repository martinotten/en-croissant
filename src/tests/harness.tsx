// Minimal DOM testing harness: the project has no @testing-library dependency, so
// this wraps `createRoot` + `act` with the handful of helpers the UI tests need.
// Lives under `tests/` so the coverage config excludes it.
import { act, type ReactElement, type ReactNode, createElement, type ComponentType } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, vi } from "vitest";

// React only runs `act` outside of a renderer when this flag is set.
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// jsdom ships no `matchMedia`, which Mantine's provider reaches for on mount. An empty
// query is the "no media query" sentinel and matches every viewport in a real browser,
// which is what `mantine-datatable` relies on to decide that a cell is visible.
if (typeof window.matchMedia !== "function") {
  window.matchMedia = (query: string) =>
    ({
      matches: query.trim() === "",
      media: query,
      onchange: null,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
      addListener: () => undefined,
      removeListener: () => undefined,
      dispatchEvent: () => false,
    }) as MediaQueryList;
}

// jsdom has no layout engine, so scrolling helpers are missing entirely.
for (const method of ["scrollTo", "scrollIntoView"] as const) {
  if (typeof Element.prototype[method] !== "function") {
    Element.prototype[method] = function noop() {} as Element["scrollTo"];
  }
}

// Mantine's autosize Textarea (JsonInput) subscribes to font loading via
// `document.fonts`, which jsdom does not implement.
if (!(document as { fonts?: unknown }).fonts) {
  Object.defineProperty(document, "fonts", {
    configurable: true,
    value: {
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
    },
  });
}

// `JSON.stringify` has no BigInt rule, and the persisted database view store keeps a
// `bigint` storage size. Mantine and the app never hit this because they read the value
// back before writing, but a test that sets the store does.
if (typeof (BigInt.prototype as { toJSON?: unknown }).toJSON !== "function") {
  (BigInt.prototype as unknown as { toJSON: () => string }).toJSON = function toJSON(this: bigint) {
    return this.toString();
  };
}

// Mantine's segmented control and sliders measure themselves with a ResizeObserver.
if (typeof globalThis.ResizeObserver !== "function") {
  class StubResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  globalThis.ResizeObserver = StubResizeObserver as unknown as typeof ResizeObserver;
}

export { act };

const cleanups: (() => void)[] = [];

afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});

export function render(ui: ReactElement) {
  const container = document.createElement("div");
  document.body.append(container);
  const root = createRoot(container);
  cleanups.push(() => {
    act(() => root.unmount());
    container.remove();
  });
  act(() => root.render(ui));

  return {
    container,
    root,
    rerender: (next: ReactElement) => act(() => root.render(next)),
    unmount: () => act(() => root.unmount()),
  };
}

export function renderHook<T>(
  hook: () => T,
  options: { wrapper?: ComponentType<{ children: ReactNode }> } = {},
) {
  const result = { current: undefined as T };

  function Probe() {
    result.current = hook();
    return null;
  }

  const renderProbe = () => {
    const element = createElement(Probe);
    return options.wrapper ? createElement(options.wrapper, { children: element }) : element;
  };
  const rendered = render(renderProbe() as ReactElement);

  return {
    result,
    container: rendered.container,
    unmount: rendered.unmount,
    // Re-renders the same probe, so the hook sees new closure values while
    // keeping its state (unlike rendering a fresh element).
    rerender: () => act(() => rendered.root.render(renderProbe() as ReactElement)),
    act,
  };
}

/** Let pending promises, effects and state updates settle. */
export function flush() {
  return act(async () => {});
}

/** Advance fake timers inside `act`, flushing the work they schedule. */
export async function advance(ms: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

export function click(element: Element) {
  act(() => {
    element.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
  });
}

export function keydown(element: Element, key: string, init: KeyboardEventInit = {}) {
  act(() => {
    element.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, ...init }));
  });
}

export function setInputValue(element: HTMLInputElement | HTMLTextAreaElement, value: string) {
  const setter = Object.getOwnPropertyDescriptor(
    element instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype,
    "value",
  )?.set;
  act(() => {
    setter?.call(element, value);
    element.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

export function selectOption(element: HTMLSelectElement, value: string) {
  act(() => {
    element.value = value;
    element.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

/**
 * Visible text of a container. Mantine injects runtime <style> rules into the
 * rendered markup, so `container.textContent` picks up CSS unless they go.
 */
export function text(container: HTMLElement) {
  const clone = container.cloneNode(true) as HTMLElement;
  for (const style of clone.querySelectorAll("style")) style.remove();
  return clone.textContent ?? "";
}

/** Poll until `predicate` stops throwing; fails the test on timeout. */
export async function waitFor(predicate: () => void, { timeout = 1000 } = {}) {
  const start = Date.now();
  for (;;) {
    try {
      predicate();
      return;
    } catch (error) {
      if (Date.now() - start > timeout) {
        throw error;
      }
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 10));
      });
    }
  }
}

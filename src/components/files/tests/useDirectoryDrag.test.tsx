import { expect, test, vi } from "vitest";
import { useDirectoryDrag } from "@/components/files/useDirectoryDrag";
import { act, renderHook } from "@/tests/harness";

function folder(rect: { left: number; top: number; width: number; height: number }) {
  const element = document.createElement("div");
  vi.spyOn(element, "getBoundingClientRect").mockReturnValue({
    ...rect,
    right: rect.left + rect.width,
    bottom: rect.top + rect.height,
    x: rect.left,
    y: rect.top,
    toJSON: () => rect,
  } as DOMRect);
  return element;
}

test("starts with no drag and no hover", () => {
  const { result } = renderHook(() => useDirectoryDrag("/doc"));

  expect(result.current.dragContextValue.draggingPath).toBeNull();
  expect(result.current.dragContextValue.hoverPath).toBeNull();
  expect(result.current.dragContextValue.documentDir).toBe("/doc");
});

test("reports the folder under the pointer", () => {
  const { result } = renderHook(() => useDirectoryDrag("/doc"));
  const outer = folder({ left: 0, top: 0, width: 200, height: 200 });

  act(() => result.current.dragContextValue.registerFolder("/doc/a", outer));
  act(() => result.current.dragContextValue.checkHover(10, 10));

  expect(result.current.dragContextValue.hoverPath).toBe("/doc/a");
});

test("prefers the smallest folder when they nest", () => {
  const { result } = renderHook(() => useDirectoryDrag("/doc"));
  const outer = folder({ left: 0, top: 0, width: 200, height: 200 });
  const inner = folder({ left: 20, top: 20, width: 40, height: 40 });

  act(() => result.current.dragContextValue.registerFolder("/doc/a", outer));
  act(() => result.current.dragContextValue.registerFolder("/doc/a/b", inner));
  act(() => result.current.dragContextValue.checkHover(30, 30));

  expect(result.current.dragContextValue.hoverPath).toBe("/doc/a/b");
});

test("falls back to the dropzone, then to nothing outside it", () => {
  const { result } = renderHook(() => useDirectoryDrag("/doc"));
  const dropzone = folder({ left: 0, top: 0, width: 100, height: 100 });
  result.current.dropzoneRef.current = dropzone;

  act(() => result.current.dragContextValue.checkHover(50, 50));
  expect(result.current.dragContextValue.hoverPath).toBe("/doc");

  act(() => result.current.dragContextValue.checkHover(500, 500));
  expect(result.current.dragContextValue.hoverPath).toBeNull();
});

test("forgets a folder that unregisters", () => {
  const { result } = renderHook(() => useDirectoryDrag("/doc"));
  const outer = folder({ left: 0, top: 0, width: 200, height: 200 });

  act(() => result.current.dragContextValue.registerFolder("/doc/a", outer));
  act(() => result.current.dragContextValue.checkHover(10, 10));
  expect(result.current.dragContextValue.hoverPath).toBe("/doc/a");

  act(() => result.current.dragContextValue.registerFolder("/doc/a", null));
  act(() => result.current.dragContextValue.checkHover(10, 10));
  expect(result.current.dragContextValue.hoverPath).toBeNull();
});

test("keeps the context value stable until its inputs change", () => {
  const { result } = renderHook(() => useDirectoryDrag("/doc"));
  const first = result.current.dragContextValue;

  act(() => result.current.dragContextValue.setHoverPath("/doc/a"));

  expect(result.current.dragContextValue).not.toBe(first);
  expect(result.current.dragContextValue.hoverPath).toBe("/doc/a");
  expect(result.current.dragContextValue.setDraggingPath).toBe(first.setDraggingPath);
});

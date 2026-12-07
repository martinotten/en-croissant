import { parseUci } from "chessops";
import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import MoveInput from "@/components/boards/MoveInput";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { defaultTree } from "@/domain/tree/tree";
import { createTreeStore } from "@/state/store/tree";
import { keydown, render, setInputValue } from "@/tests/harness";

function mount() {
  const store = createTreeStore(undefined, defaultTree());
  const makeMove = vi.fn<(args: { payload: unknown }) => void>();
  store.setState({ makeMove });
  const { container } = render(
    <MantineProvider>
      <TreeStateContext.Provider value={store}>
        <MoveInput currentNode={store.getState().root} />
      </TreeStateContext.Provider>
    </MantineProvider>,
  );
  return {
    store,
    makeMove,
    container,
    input: container.querySelector("input") as HTMLInputElement,
  };
}

test("types a move into the field", () => {
  const { input } = mount();

  setInputValue(input, "Nf3");

  expect(input.value).toBe("Nf3");
});

test("submits a legal move and clears the field", () => {
  const { input, makeMove } = mount();

  setInputValue(input, "e4");
  keydown(input, "Enter");

  expect(makeMove).toHaveBeenCalledTimes(1);
  expect(makeMove.mock.calls[0][0]).toEqual({ payload: parseUci("e2e4") });
  expect(input.value).toBe("");
});

test("flags an illegal move and clears the flag on the next keystroke", () => {
  const { input, makeMove } = mount();

  setInputValue(input, "Qh5z");
  keydown(input, "Enter");

  expect(makeMove).not.toHaveBeenCalled();
  // A bare Mantine Input surfaces `error` as aria-invalid, not as text.
  expect(input.getAttribute("aria-invalid")).toBe("true");

  setInputValue(input, "Qh5");
  expect(input.getAttribute("aria-invalid")).toBeNull();
});

test("ignores Enter on an empty field and other keys", () => {
  const { input, makeMove } = mount();

  keydown(input, "Enter");
  setInputValue(input, "e4");
  keydown(input, "a");

  expect(makeMove).not.toHaveBeenCalled();
});

test("trims the submitted move", () => {
  const { input, makeMove } = mount();

  setInputValue(input, "  e4  ");
  keydown(input, "Enter");

  expect(makeMove).toHaveBeenCalledTimes(1);
});

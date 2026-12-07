import { MantineProvider } from "@mantine/core";
import { SWRConfig } from "swr";
import { expect, test, vi } from "vitest";
import OpeningName from "@/components/common/OpeningName";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { defaultTree } from "@/domain/tree/tree";
import { createTreeStore } from "@/state/store/tree";
import { flush, render, waitFor } from "@/tests/harness";

const getOpeningFromFens = vi.hoisted(() =>
  vi.fn<(fens: string[]) => Promise<{ status: string; data: string }>>(() =>
    Promise.resolve({ status: "ok", data: "Sicilian Defence" }),
  ),
);

vi.mock("@/bindings", () => ({ commands: { getOpeningFromFens } }));

function mount() {
  const store = createTreeStore(undefined, defaultTree());
  const { container } = render(
    <MantineProvider>
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <TreeStateContext.Provider value={store}>
          <OpeningName />
        </TreeStateContext.Provider>
      </SWRConfig>
    </MantineProvider>,
  );
  return { container, store };
}

function visibleText(container: HTMLElement) {
  const clone = container.cloneNode(true) as HTMLElement;
  for (const style of clone.querySelectorAll("style")) style.remove();
  return (clone.textContent ?? "").trim();
}

test("shows the opening the backend reports for the current line", async () => {
  const { container, store } = mount();

  await waitFor(() => expect(visibleText(container)).toBe("Sicilian Defence"));

  expect(getOpeningFromFens).toHaveBeenCalledWith([store.getState().root.fen]);
});

test("stays empty when the backend cannot name the line", async () => {
  getOpeningFromFens.mockResolvedValueOnce({ status: "error", data: "Bogus" });
  const { container } = mount();

  await waitFor(() => expect(getOpeningFromFens).toHaveBeenCalled());
  await flush();
  expect(visibleText(container)).toBe("");
});

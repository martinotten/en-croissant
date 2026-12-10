import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { beforeEach, expect, test, vi } from "vitest";
import ConfirmChangesModal from "@/components/tabs/ConfirmChangesModal";
import type { TreeStore } from "@/state/store/tree";
import type { Tab } from "@/utils/tabs";
import { click, flush, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  saveToFile: vi.fn<(options: Record<string, unknown>) => Promise<boolean>>(),
}));

vi.mock("@tanstack/react-router", () => ({
  useLoaderData: () => ({ documentDir: "/docs" }),
}));
// tabsAtom imports the rest of @/utils/tabs, so only saveToFile is replaced.
vi.mock("@/utils/tabs", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/tabs")>()),
  saveToFile: mocks.saveToFile,
}));

const tab: Tab = {
  name: "Tab.Analysis",
  value: "an-1",
  type: "analysis",
  gameOrigin: { kind: "none" },
};

function mount(
  getStore: () => TreeStore | undefined = () => ({ marker: true }) as unknown as TreeStore,
) {
  const onConfirm = vi.fn<() => void>();
  const onClose = vi.fn<() => void>();
  render(
    <MantineProvider>
      <Provider store={createStore()}>
        <ConfirmChangesModal
          opened
          onClose={onClose}
          onConfirm={onConfirm}
          tab={tab}
          getStore={getStore}
        />
      </Provider>
    </MantineProvider>,
  );
  const buttons = [...document.body.querySelectorAll("button")];
  return {
    onConfirm,
    onClose,
    closeWithoutSaving: buttons.find(
      (button) => button.textContent === "Close Without Saving",
    ) as HTMLButtonElement,
    saveAndClose: buttons.find(
      (button) => button.textContent === "Save and Close",
    ) as HTMLButtonElement,
  };
}

beforeEach(() => {
  mocks.saveToFile.mockReset();
});

test("closes without saving through the confirm button", () => {
  const { onConfirm, onClose, closeWithoutSaving } = mount();
  click(closeWithoutSaving);
  expect(onConfirm).toHaveBeenCalledTimes(1);
  expect(onClose).toHaveBeenCalledTimes(1);
  expect(mocks.saveToFile).not.toHaveBeenCalled();
});

test("saves through the store getter and confirms", async () => {
  mocks.saveToFile.mockResolvedValue(true);
  const { onConfirm, onClose, saveAndClose } = mount();
  click(saveAndClose);
  await flush();
  expect(mocks.saveToFile).toHaveBeenCalledWith(
    expect.objectContaining({ dir: "/docs", tab, isUserSave: true }),
  );
  expect(onConfirm).toHaveBeenCalledTimes(1);
  expect(onClose).toHaveBeenCalledTimes(1);
});

test("stays open when the save declines", async () => {
  mocks.saveToFile.mockResolvedValue(false);
  const { onConfirm, onClose, saveAndClose } = mount();
  click(saveAndClose);
  await flush();
  expect(mocks.saveToFile).toHaveBeenCalledTimes(1);
  expect(onConfirm).not.toHaveBeenCalled();
  expect(onClose).not.toHaveBeenCalled();
});

test("flags a missing store instead of saving", () => {
  const { saveAndClose } = mount(() => undefined);
  click(saveAndClose);
  expect(mocks.saveToFile).not.toHaveBeenCalled();
  expect(text(document.body)).toContain("Could not save changes. Please try again.");
});

test("flags a thrown save", async () => {
  mocks.saveToFile.mockRejectedValue(new Error("disk"));
  const { onConfirm, saveAndClose } = mount();
  click(saveAndClose);
  await flush();
  expect(text(document.body)).toContain("Could not save changes. Please try again.");
  expect(onConfirm).not.toHaveBeenCalled();
});

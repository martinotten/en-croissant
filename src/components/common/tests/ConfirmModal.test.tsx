import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import ConfirmModal from "@/components/common/ConfirmModal";
import { click, render, text } from "@/tests/harness";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

function mount() {
  const onConfirm = vi.fn<() => void>();
  const onClose = vi.fn<() => void>();

  render(
    <MantineProvider>
      <ConfirmModal
        title="Remove game"
        description="This cannot be undone"
        onConfirm={onConfirm}
        opened
        onClose={onClose}
      />
    </MantineProvider>,
  );

  const buttons = [...document.body.querySelectorAll("button")];
  return {
    onConfirm,
    onClose,
    body: document.body,
    cancel: buttons.find((button) => button.textContent === "Common.Cancel") as HTMLButtonElement,
    remove: buttons.find((button) => button.textContent === "Common.Delete") as HTMLButtonElement,
  };
}

test("shows the question, the warning and both buttons", () => {
  const { body } = mount();

  const visible = text(body);
  expect(visible).toContain("Remove game");
  expect(visible).toContain("This cannot be undone");
  expect(visible).toContain("Common.CannotUndo");
});

test("confirms on the destructive button and leaves closing to the caller", () => {
  const { onConfirm, onClose, remove } = mount();

  click(remove);

  expect(onConfirm).toHaveBeenCalledTimes(1);
  expect(onClose).not.toHaveBeenCalled();
});

test("lets the caller relabel the destructive button", () => {
  render(
    <MantineProvider>
      <ConfirmModal
        title="Remove game"
        description="Gone"
        confirmLabel="Remove"
        onConfirm={vi.fn<() => void>()}
        opened
        onClose={vi.fn<() => void>()}
      />
    </MantineProvider>,
  );

  const labels = [...document.body.querySelectorAll("button")].map((button) => button.textContent);
  expect(labels).toContain("Remove");
  expect(labels).not.toContain("Common.Delete");
});

test("only closes on cancel", () => {
  const { onConfirm, onClose, cancel } = mount();

  click(cancel);

  expect(onConfirm).not.toHaveBeenCalled();
  expect(onClose).toHaveBeenCalledTimes(1);
});

import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import FileInput from "@/components/common/FileInput";
import { click, render } from "@/tests/harness";

function mount(props: { filename: string | null; disabled?: boolean }) {
  const onClick = vi.fn<() => void>();
  const { container } = render(
    <MantineProvider>
      <FileInput
        label="Database"
        description="Pick a file"
        onClick={onClick}
        withAsterisk
        {...props}
      />
    </MantineProvider>,
  );
  return { onClick, container, button: container.querySelector("button") as HTMLButtonElement };
}

test("renders the label, description and filename", () => {
  const { container } = mount({ filename: "lichess.pgn" });

  expect(container.textContent).toContain("Database");
  expect(container.textContent).toContain("Pick a file");
  expect(container.textContent).toContain("lichess.pgn");
});

test("reports clicks on the button", () => {
  const { onClick, button } = mount({ filename: "lichess.pgn" });

  click(button);

  expect(onClick).toHaveBeenCalledTimes(1);
});

test("honours the disabled state", () => {
  const { onClick, button } = mount({ filename: null, disabled: true });

  click(button);

  expect(button.disabled).toBe(true);
  expect(onClick).not.toHaveBeenCalled();
});

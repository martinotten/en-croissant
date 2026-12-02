import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import { BoardBar } from "@/components/boards/BoardBar";
import { click, render } from "@/tests/harness";

// Mantine injects <style> tags into the container, so read the text without them.
function visibleText(container: HTMLElement) {
  const clone = container.cloneNode(true) as HTMLElement;
  for (const style of clone.querySelectorAll("style")) style.remove();
  return clone.textContent ?? "";
}

function mount(props: Partial<Parameters<typeof BoardBar>[0]> = {}) {
  const onNameClick = vi.fn<() => void>();
  const { container } = render(
    <MantineProvider>
      <BoardBar name="Magnus" onNameClick={onNameClick} height="2rem" {...props}>
        <span>child</span>
      </BoardBar>
    </MantineProvider>,
  );
  return { container, onNameClick };
}

test("shows the player name and rating", () => {
  const { container } = mount({ rating: 2850 });

  expect(visibleText(container)).toContain("Magnus");
  expect(visibleText(container)).toContain("(2850)");
});

test("hides a placeholder name and an empty rating", () => {
  const { container } = mount({ name: "?", rating: null });

  expect(visibleText(container)).not.toContain("?");
  expect(visibleText(container)).not.toContain("(");
});

test("treats a zero rating as absent instead of printing a stray 0", () => {
  const { container } = mount({ rating: 0 });

  expect(visibleText(container)).not.toContain("0");
});

test("renders children and reports name clicks", () => {
  const { container, onNameClick } = mount();
  const name = container.querySelector("p") as HTMLElement;

  expect(visibleText(container)).toContain("child");
  click(name);
  expect(onNameClick).toHaveBeenCalledTimes(1);
});

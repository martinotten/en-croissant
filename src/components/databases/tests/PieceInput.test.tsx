import { MantineProvider } from "@mantine/core";
import { describe, expect, it, vi } from "vitest";
import { PieceCountEditor, PieceToggleBar } from "../PieceInput";
import { click, render, setInputValue, text } from "@/tests/harness";

function buttonByTitle(container: HTMLElement, title: string) {
  return [...container.querySelectorAll("button")].find(
    (b) => b.getAttribute("title") === title,
  ) as HTMLButtonElement;
}
function buttonByText(container: HTMLElement, label: string) {
  return [...container.querySelectorAll("button")].find(
    (b) => b.textContent === label,
  ) as HTMLButtonElement;
}

function mountToggle(value: string, excludeKing = false) {
  const onChange = vi.fn<(v: string) => void>();
  const { container } = render(
    <MantineProvider>
      <PieceToggleBar value={value} onChange={onChange} excludeKing={excludeKing} />
    </MantineProvider>,
  );
  return { container, onChange };
}

describe("PieceToggleBar", () => {
  it("marks the pieces present in the value as pressed", () => {
    const { container } = mountToggle("Q");
    expect(buttonByTitle(container, "Queen").getAttribute("aria-pressed")).toBe("true");
    expect(buttonByTitle(container, "Rook").getAttribute("aria-pressed")).toBe("false");
  });

  it("adds a missing piece and removes a present one", () => {
    const { container, onChange } = mountToggle("");
    click(buttonByTitle(container, "Rook"));
    expect(onChange).toHaveBeenCalledWith("R");

    const toggled = mountToggle("R");
    click(buttonByTitle(toggled.container, "Rook"));
    expect(toggled.onChange).toHaveBeenCalledWith("");
  });

  it("keeps the other pieces when one is added", () => {
    const { container, onChange } = mountToggle("Q");
    click(buttonByTitle(container, "Rook"));
    expect(onChange).toHaveBeenCalledWith("QR");
  });

  it("clears the whole value", () => {
    const { container, onChange } = mountToggle("QR");
    click(buttonByText(container, "Clear"));
    expect(onChange).toHaveBeenCalledWith("");
  });

  it("disables Clear while the value is empty", () => {
    const { container } = mountToggle("");
    expect(buttonByText(container, "Clear").disabled).toBe(true);
  });

  it("hides the king and explains a quiet move when it is excluded", () => {
    const { container } = mountToggle("", true);
    expect(buttonByTitle(container, "King")).toBeUndefined();
    expect(text(container)).toContain("Quiet move");
  });

  it("does not explain a quiet move while a piece is set", () => {
    const { container } = mountToggle("Q", true);
    expect(text(container)).not.toContain("Quiet move");
  });
});

function mountEditor(type: "material" | "imbalance", value: string) {
  const onChange = vi.fn<(v: string) => void>();
  const { container } = render(
    <MantineProvider>
      <PieceCountEditor type={type} value={value} onChange={onChange} />
    </MantineProvider>,
  );
  return { container, onChange };
}

describe("PieceCountEditor", () => {
  it("renders five counted pieces for each side", () => {
    const { container } = mountEditor("material", "KQRKB");
    // No king cell: 5 pieces x 2 sides.
    expect(container.querySelectorAll("input")).toHaveLength(10);
    expect(text(container)).toContain("White");
    expect(text(container)).toContain("Black");
  });

  it("rebuilds a material string when a white count changes", () => {
    const { container, onChange } = mountEditor("material", "KQRKB");
    // The first number input is white's queen (count 1). Raise it to 3.
    const whiteQueen = container.querySelectorAll("input")[0] as HTMLInputElement;
    setInputValue(whiteQueen, "3");
    expect(onChange).toHaveBeenCalledWith("KQQQRKB");
  });

  it("rebuilds an imbalance string when a count changes", () => {
    const { container, onChange } = mountEditor("imbalance", "QRvB");
    const whiteQueen = container.querySelectorAll("input")[0] as HTMLInputElement;
    setInputValue(whiteQueen, "2");
    expect(onChange).toHaveBeenCalledWith("QQRvB");
  });

  it("treats a kingless imbalance value as all white", () => {
    const { container, onChange } = mountEditor("imbalance", "QR");
    // parseImbalance with no "v" puts every piece on white; the first input is
    // white's queen, so clearing it yields black-only "" -> "v" form.
    const whiteQueen = container.querySelectorAll("input")[0] as HTMLInputElement;
    setInputValue(whiteQueen, "0");
    expect(onChange).toHaveBeenCalledWith("Rv");
  });

  it("clears the editor", () => {
    const { container, onChange } = mountEditor("material", "KQRKB");
    click(buttonByText(container, "Clear"));
    expect(onChange).toHaveBeenCalledWith("");
  });

  it("disables Clear while the value is empty", () => {
    const { container } = mountEditor("imbalance", "");
    expect(buttonByText(container, "Clear").disabled).toBe(true);
  });
});

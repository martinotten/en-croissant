import { expect, test } from "vitest";
import Chessboard from "@/components/icons/Chessboard";
import { render } from "@/tests/harness";

test("renders the board glyph at a default size of 24", () => {
  const { container } = render(<Chessboard />);
  const svg = container.querySelector("svg");

  expect(container.querySelector("title")?.textContent).toBe("Chessboard");
  expect(svg?.getAttribute("width")).toBe("24");
  expect(svg?.getAttribute("height")).toBe("24");
  expect(svg?.getAttribute("fill")).toBe("currentColor");
});

test("honours a custom size", () => {
  const { container } = render(<Chessboard size={48} />);
  const svg = container.querySelector("svg");

  expect(svg?.getAttribute("width")).toBe("48");
  expect(svg?.getAttribute("height")).toBe("48");
});

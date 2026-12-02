import { expect, test } from "vitest";
import { FileIcon } from "@/components/files/FileIcon";
import type { FileType } from "@/components/files/file";
import { render } from "@/tests/harness";

const ICONS: [FileType, string][] = [
  ["repertoire", "tabler-icon-book"],
  ["game", "tabler-icon-chess"],
  ["tournament", "tabler-icon-trophy"],
  ["puzzle", "tabler-icon-puzzle"],
];

test.each(ICONS)("renders the %s glyph for %s files", (type, icon) => {
  const { container } = render(<FileIcon type={type} />);
  const svg = container.querySelector("svg");

  expect(svg).not.toBeNull();
  expect(svg?.getAttribute("class")).toContain(icon);
});

test("falls back to a plain file glyph for unknown types", () => {
  const { container } = render(<FileIcon type={"sound" as FileType} />);

  expect(container.querySelector("svg")?.getAttribute("class")).toContain("tabler-icon-file");
});

test("forwards extra svg props", () => {
  const { container } = render(<FileIcon type="game" size={32} stroke={1} />);
  const svg = container.querySelector("svg");

  expect(svg?.getAttribute("width")).toBe("32");
  expect(svg?.getAttribute("stroke-width")).toBe("1");
});

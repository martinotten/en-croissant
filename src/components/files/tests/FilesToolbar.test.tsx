import { MantineProvider } from "@mantine/core";
import { createRef, type ReactElement } from "react";
import { describe, expect, it, vi } from "vitest";
import { FilesFilterChips, FilesToolbar } from "../FilesToolbar";
import { click, keydown, render, setInputValue, text } from "@/tests/harness";

function wrap(ui: ReactElement) {
  return render(<MantineProvider>{ui}</MantineProvider>);
}

// A Chip renders <Box>{[<input type=checkbox>, <Box component=label>{text}</Box>]}</Box>,
// so the input is a sibling of the text label, not a descendant. Find it via its
// parent (the chip root), whose text is the chip's own label.
function chipInput(container: HTMLElement, typeLabel: string) {
  return [...container.querySelectorAll("input[type='checkbox']")].find((input) =>
    input.parentElement?.textContent?.includes(typeLabel),
  ) as HTMLInputElement;
}

describe("FilesFilterChips", () => {
  it("renders one chip per file type", () => {
    const { container } = wrap(<FilesFilterChips filter={null} setFilter={() => {}} />);
    const label = text(container);
    for (const type of ["Game", "Repertoire", "Tournament", "Puzzle", "Other"]) {
      expect(label).toContain(`Files.FileType.${type}`);
    }
    expect(container.querySelectorAll("input[type='checkbox']")).toHaveLength(5);
  });

  it("reports the chosen type when a chip is checked", () => {
    const setFilter = vi.fn<(value: string | null) => void>();
    const { container } = wrap(<FilesFilterChips filter={null} setFilter={setFilter} />);
    click(chipInput(container, "Files.FileType.Game"));
    expect(setFilter).toHaveBeenCalledWith("game");
  });

  it("clears the filter when the checked chip is toggled off", () => {
    const setFilter = vi.fn<(value: string | null) => void>();
    const { container } = wrap(<FilesFilterChips filter="puzzle" setFilter={setFilter} />);
    const input = chipInput(container, "Files.FileType.Puzzle");
    expect(input.checked).toBe(true);
    click(input);
    expect(setFilter).toHaveBeenCalledWith(null);
  });
});

function mountToolbar(overrides: Partial<Parameters<typeof FilesToolbar>[0]> = {}) {
  const setSearch = vi.fn<(value: string) => void>();
  const onCreateFile = vi.fn<() => void>();
  const onCreateDirectory = vi.fn<() => void>();
  const searchInputRef = createRef<HTMLInputElement>();
  const rendered = wrap(
    <FilesToolbar
      search=""
      setSearch={setSearch}
      searchInputRef={searchInputRef}
      onCreateFile={onCreateFile}
      onCreateDirectory={onCreateDirectory}
      {...overrides}
    />,
  );
  return { ...rendered, setSearch, onCreateFile, onCreateDirectory, searchInputRef };
}

describe("FilesToolbar", () => {
  it("reports the search text", () => {
    const { container, setSearch } = mountToolbar();
    setInputValue(container.querySelector("input") as HTMLInputElement, "abc");
    expect(setSearch).toHaveBeenCalledWith("abc");
  });

  it("clears the search on Escape and blurs the input", () => {
    const { container, setSearch, searchInputRef } = mountToolbar({ search: "abc" });
    const input = container.querySelector("input") as HTMLInputElement;
    keydown(input, "Escape");
    expect(setSearch).toHaveBeenCalledWith("");
    expect(searchInputRef.current).toBe(input);
  });

  it("swallows cmd/ctrl+f without changing the search", () => {
    const { container, setSearch } = mountToolbar();
    keydown(container.querySelector("input") as HTMLInputElement, "f", { ctrlKey: true });
    keydown(container.querySelector("input") as HTMLInputElement, "f", { metaKey: true });
    expect(setSearch).not.toHaveBeenCalled();
  });

  it("wires the create-file and create-directory actions", () => {
    const { container, onCreateFile, onCreateDirectory } = mountToolbar();
    const buttons = container.querySelectorAll("button");
    expect(buttons).toHaveLength(2);
    click(buttons[0]);
    click(buttons[1]);
    expect(onCreateFile).toHaveBeenCalled();
    expect(onCreateDirectory).toHaveBeenCalled();
  });
});

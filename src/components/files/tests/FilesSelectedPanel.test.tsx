import { MantineProvider } from "@mantine/core";
import { describe, expect, it, vi } from "vitest";
import { FilesSelectedPanel } from "../FilesSelectedPanel";
import type { Directory, FileMetadata } from "../file";
import { render, text } from "@/tests/harness";

// FileCard pulls in GamePreview/GameSelector/commands; stub it to test only the
// panel's own branch selection.
vi.mock("../FileCard", () => ({ default: () => <div data-testid="file-card" /> }));

const file: FileMetadata = {
  type: "file",
  name: "game",
  path: "/games/game.pgn",
  numGames: 3,
  metadata: { type: "game", tags: [] },
  lastModified: 0,
};

function directory(children: FileMetadata[]): Directory {
  return { type: "directory", name: "openings", path: "/games/openings", children };
}

function mount(selected: Directory | FileMetadata | null) {
  const { container } = render(
    <MantineProvider>
      <FilesSelectedPanel
        selected={selected}
        games={new Map()}
        setGames={() => {}}
        onEdit={() => {}}
      />
    </MantineProvider>,
  );
  return { container };
}

describe("FilesSelectedPanel", () => {
  it("shows the no-selection placeholder", () => {
    const { container } = mount(null);
    expect(text(container)).toContain("Files.NoSelection");
  });

  it("renders the file card for a file entry", () => {
    const { container } = mount(file);
    expect(container.querySelector('[data-testid="file-card"]')).not.toBeNull();
  });

  it("renders a directory summary with a plural item count", () => {
    const { container } = mount(directory([file, file]));
    const label = text(container);
    expect(label).toContain("openings");
    expect(label).toContain("2 items");
  });

  it("uses the singular form for one item", () => {
    const { container } = mount(directory([file]));
    expect(text(container)).toContain("1 item");
  });

  it("renders zero items for an empty directory", () => {
    const { container } = mount(directory([]));
    expect(text(container)).toContain("0 items");
  });
});

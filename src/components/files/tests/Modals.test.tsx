import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { CreateDirectoryModal, CreateModal, EditModal } from "../Modals";
import type { Directory, FileMetadata } from "../file";
import { act, click, render, setInputValue, text } from "@/tests/harness";

type CreateOptions = { filename: string; filetype: string; pgn: string; dir: string };

const mocks = vi.hoisted(() => ({
  createFile: vi.fn<(options: CreateOptions) => Promise<unknown>>(),
  writeTextFile: vi.fn<() => Promise<void>>(),
  rename: vi.fn<() => Promise<void>>(),
  mkdir: vi.fn<() => Promise<void>>(),
  exists: vi.fn<() => Promise<boolean>>(),
  resolve: vi.fn<(...parts: string[]) => Promise<string>>(),
  dirname: vi.fn<(path: string) => Promise<string>>(),
}));

vi.mock("@/utils/files", () => ({ createFile: mocks.createFile }));
vi.mock("@tauri-apps/plugin-fs", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/plugin-fs")>()),
  writeTextFile: mocks.writeTextFile,
  rename: mocks.rename,
  mkdir: mocks.mkdir,
  exists: mocks.exists,
}));
vi.mock("@tauri-apps/api/path", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/api/path")>()),
  resolve: mocks.resolve,
  dirname: mocks.dirname,
}));
vi.mock("@tanstack/react-router", () => ({
  useLoaderData: () => ({ documentDir: "/docs" }),
}));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));
// GenericCard is a focusable card; a button keeps the filetype pick testable
vi.mock("../../common/GenericCard", () => ({
  default: ({
    id,
    isSelected,
    setSelected,
    Header,
  }: {
    id: string;
    isSelected: boolean;
    setSelected: (value: string) => void;
    Header: React.ReactNode;
  }) => (
    <button
      type="button"
      data-testid={`type-${id}`}
      data-selected={isSelected}
      onClick={() => setSelected(id)}
    >
      {Header}
    </button>
  ),
}));

const metadata: FileMetadata = {
  type: "file",
  name: "opening",
  path: "/docs/opening.pgn",
  numGames: 3,
  lastModified: 0,
  metadata: { type: "game", tags: [] },
};
const directory: Directory = {
  type: "directory",
  name: "openings",
  path: "/docs/openings",
  children: [],
};

// Mantine mounts modals in a portal, so every lookup runs against the body
function nameInput() {
  const input = document.body.querySelector("input") as HTMLInputElement;
  if (!input) throw new Error("no text input");
  return input;
}

function submit() {
  const form = document.body.querySelector("form");
  if (!form) throw new Error("no form");
  act(() => {
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  });
}

function byTestId(testId: string) {
  const element = document.body.querySelector(`[data-testid="${testId}"]`);
  if (!element) throw new Error(`no element ${testId}`);
  return element;
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.resolve.mockImplementation(async (...parts: string[]) => parts.join("/"));
  mocks.dirname.mockImplementation(async (path: string) => path.slice(0, path.lastIndexOf("/")));
  mocks.exists.mockResolvedValue(false);
  mocks.createFile.mockResolvedValue({ isErr: false, value: metadata });
});

describe("CreateModal", () => {
  it("creates a file in the documents directory", async () => {
    const setFiles = vi.fn<(files: (FileMetadata | Directory)[]) => void>();
    const setSelected =
      vi.fn<React.Dispatch<React.SetStateAction<FileMetadata | Directory | null>>>();
    const setOpened = vi.fn<(opened: boolean) => void>();
    render(
      <MantineProvider>
        <CreateModal
          opened
          setOpened={setOpened}
          files={[]}
          setFiles={setFiles}
          setSelected={setSelected}
          selected={null}
        />
      </MantineProvider>,
    );

    setInputValue(nameInput(), "  new game  ");
    click(byTestId("type-puzzle"));
    submit();
    await act(async () => {});

    expect(mocks.createFile).toHaveBeenCalledWith({
      filename: "new game",
      filetype: "puzzle",
      pgn: "",
      dir: "/docs",
    });
    expect(setFiles).toHaveBeenCalledWith([metadata]);
    expect(setSelected).toHaveBeenCalledWith(metadata);
    expect(setOpened).toHaveBeenCalledWith(false);
  });

  it("creates the file inside the selected directory", async () => {
    render(
      <MantineProvider>
        <CreateModal
          opened
          setOpened={vi.fn()}
          files={[]}
          setFiles={vi.fn()}
          setSelected={vi.fn()}
          selected={directory}
        />
      </MantineProvider>,
    );

    setInputValue(nameInput(), "x");
    submit();
    await act(async () => {});

    expect(mocks.createFile.mock.calls[0][0].dir).toBe("/docs/openings");
  });

  it("creates the file next to the selected file", async () => {
    render(
      <MantineProvider>
        <CreateModal
          opened
          setOpened={vi.fn()}
          files={[]}
          setFiles={vi.fn()}
          setSelected={vi.fn()}
          selected={metadata}
        />
      </MantineProvider>,
    );

    setInputValue(nameInput(), "x");
    submit();
    await act(async () => {});

    expect(mocks.dirname).toHaveBeenCalledWith("/docs/opening.pgn");
    expect(mocks.createFile.mock.calls[0][0].dir).toBe("/docs");
  });

  it("refuses an empty name and reports a failed creation", async () => {
    mocks.createFile.mockResolvedValue({ isErr: true, error: new Error("taken") });
    const setOpened = vi.fn();
    render(
      <MantineProvider>
        <CreateModal
          opened
          setOpened={setOpened}
          files={[]}
          setFiles={vi.fn()}
          setSelected={vi.fn()}
          selected={null}
        />
      </MantineProvider>,
    );

    submit();
    await act(async () => {});

    expect(text(document.body)).toContain("Common.RequireName");
    expect(mocks.createFile).not.toHaveBeenCalled();

    setInputValue(nameInput(), "x");
    submit();
    await act(async () => {});

    expect(text(document.body)).toContain("taken");
    expect(setOpened).not.toHaveBeenCalledWith(false);
  });

  it("marks the selected filetype", () => {
    render(
      <MantineProvider>
        <CreateModal
          opened
          setOpened={vi.fn()}
          files={[]}
          setFiles={vi.fn()}
          setSelected={vi.fn()}
          selected={null}
        />
      </MantineProvider>,
    );

    expect(byTestId("type-game").getAttribute("data-selected")).toBe("true");
    expect(byTestId("type-puzzle").getAttribute("data-selected")).toBe("false");
  });
});

describe("EditModal", () => {
  function renderEdit(selected: FileMetadata | Directory | null = metadata) {
    const mutate = vi.fn<() => void>();
    const setSelected =
      vi.fn<React.Dispatch<React.SetStateAction<FileMetadata | Directory | null>>>();
    const setOpened = vi.fn<(opened: boolean) => void>();
    const view = render(
      <MantineProvider>
        <EditModal
          opened
          setOpened={setOpened}
          mutate={mutate}
          setSelected={setSelected}
          metadata={metadata}
        />
      </MantineProvider>,
    );
    return { ...view, mutate, setSelected, setOpened };
  }

  it("renames the file and its info sidecar", async () => {
    const { mutate, setSelected, setOpened } = renderEdit();

    setInputValue(nameInput(), "renamed");
    click(byTestId("type-repertoire"));
    submit();
    await act(async () => {});

    expect(mocks.writeTextFile).toHaveBeenCalledWith(
      "/docs/opening.info",
      JSON.stringify({ type: "repertoire", tags: [] }),
    );
    expect(mocks.rename).toHaveBeenCalledWith("/docs/opening.pgn", "/docs/renamed.pgn");
    expect(mocks.rename).toHaveBeenCalledWith("/docs/opening.info", "/docs/renamed.info");
    expect(mutate).toHaveBeenCalled();
    expect(setOpened).toHaveBeenCalledWith(false);

    const update = setSelected.mock.calls[0][0] as (
      current: FileMetadata | Directory | null,
    ) => FileMetadata | Directory | null;
    const edited = update(metadata);
    expect(edited).not.toBe(metadata);
    expect(edited).toMatchObject({
      name: "renamed",
      path: "/docs/renamed.pgn",
      numGames: 3,
    });
    expect((edited as FileMetadata).metadata).toEqual({ type: "repertoire", tags: [] });
  });

  it("leaves another selection alone", async () => {
    const { setSelected } = renderEdit();
    submit();
    await act(async () => {});

    const update = setSelected.mock.calls[0][0] as (
      current: FileMetadata | Directory | null,
    ) => FileMetadata | Directory | null;
    const other = { ...metadata, path: "/docs/other.pgn" };
    expect(update(other)).toBe(other);
  });
});

describe("CreateDirectoryModal", () => {
  function renderDirectory(selected: FileMetadata | Directory | null = null) {
    const mutate = vi.fn<() => void>();
    const setOpened = vi.fn<(opened: boolean) => void>();
    const view = render(
      <MantineProvider>
        <CreateDirectoryModal opened setOpened={setOpened} mutate={mutate} selected={selected} />
      </MantineProvider>,
    );
    return { ...view, mutate, setOpened };
  }

  it("creates the directory and refreshes the listing", async () => {
    const { mutate, setOpened } = renderDirectory();

    setInputValue(nameInput(), " openings ");
    submit();
    await act(async () => {});

    expect(mocks.resolve).toHaveBeenCalledWith("/docs", "openings");
    expect(mocks.mkdir).toHaveBeenCalledWith("/docs/openings");
    expect(mutate).toHaveBeenCalled();
    expect(setOpened).toHaveBeenCalledWith(false);
  });

  it("creates the directory inside the selection", async () => {
    renderDirectory(directory);

    setInputValue(nameInput(), "nested");
    submit();
    await act(async () => {});

    expect(mocks.resolve).toHaveBeenCalledWith("/docs/openings", "nested");
  });

  it("refuses an empty name and a name that already exists", async () => {
    mocks.exists.mockResolvedValue(true);
    const { mutate } = renderDirectory();

    submit();
    await act(async () => {});
    expect(text(document.body)).toContain("Common.RequireName");

    setInputValue(nameInput(), "openings");
    submit();
    await act(async () => {});
    expect(text(document.body)).toContain("Files.CreateDirectory.AlreadyExists");
    expect(mocks.mkdir).not.toHaveBeenCalled();
    expect(mutate).not.toHaveBeenCalled();
  });

  it("reports a failing mkdir", async () => {
    mocks.mkdir.mockRejectedValue(new Error("read only"));
    const { container } = renderDirectory();

    setInputValue(nameInput(), "openings");
    submit();
    await act(async () => {});

    expect(text(document.body)).toContain("read only");
  });
});

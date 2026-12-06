import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import FilesPage from "../FilesPage";
import type { Directory, FileMetadata } from "../file";
import { act, click, keydown, render, setInputValue, text } from "@/tests/harness";

type Entry = FileMetadata | Directory;

type TreeProps = {
  files: Entry[] | undefined;
  refreshDirectory: () => Promise<unknown>;
  selectedFile: Entry | null;
  setSelectedFile: (file: Entry | null) => void;
  onRequestDelete: (file: Entry) => void;
  search: string;
  filter: string;
};

type SelectedProps = {
  selected: Entry | null;
  games: Map<number, string>;
  onEdit: () => void;
};

type ModalProps = { opened: boolean };

const mocks = vi.hoisted(() => ({
  data: [] as Entry[] | undefined,
  isLoading: false,
  error: undefined as unknown,
  mutate: vi.fn<() => Promise<unknown>>(),
  remove: vi.fn<(...args: unknown[]) => Promise<void>>(),
}));

vi.mock("swr", () => ({
  default: () => ({
    data: mocks.data,
    isLoading: mocks.isLoading,
    error: mocks.error,
    mutate: mocks.mutate,
  }),
}));
vi.mock("@tanstack/react-router", () => ({
  useLoaderData: () => ({ documentDir: "/docs" }),
}));
vi.mock("@tauri-apps/plugin-fs", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/plugin-fs")>()),
  remove: mocks.remove,
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

vi.mock("../../common/OpenFolderButton", () => ({
  default: ({ folder }: { folder: string }) => <div data-testid="open-folder">{folder}</div>,
}));
vi.mock("../../common/ConfirmModal", () => ({
  default: ({
    opened,
    onConfirm,
    onClose,
  }: {
    opened: boolean;
    onConfirm: () => void;
    onClose: () => void;
  }) =>
    opened ? (
      <div data-testid="confirm-modal">
        <button type="button" onClick={onConfirm}>
          confirm
        </button>
        <button type="button" onClick={onClose}>
          cancel
        </button>
      </div>
    ) : null,
}));

// The tree has its own test; here it is the seam the page drives.
let treeProps: TreeProps | undefined;
vi.mock("../DirectoryTree", async () => {
  const { createContext } = await import("react");
  return {
    DragContext: createContext(null),
    default: (props: TreeProps) => {
      treeProps = props;
      return <div data-testid="directory-tree" />;
    },
  };
});

let selectedProps: SelectedProps | undefined;
vi.mock("../FilesSelectedPanel", () => ({
  FilesSelectedPanel: (props: SelectedProps) => {
    selectedProps = props;
    return <div data-testid="selected-panel" />;
  },
}));

let createProps: ModalProps | undefined;
let createDirProps: ModalProps | undefined;
let editProps: ModalProps | undefined;
vi.mock("../Modals", () => ({
  CreateModal: (props: ModalProps) => {
    createProps = props;
    return <div data-testid="create-modal" />;
  },
  CreateDirectoryModal: (props: ModalProps) => {
    createDirProps = props;
    return <div data-testid="create-directory-modal" />;
  },
  EditModal: (props: ModalProps) => {
    editProps = props;
    return <div data-testid="edit-modal" />;
  },
}));

const file: FileMetadata = {
  type: "file",
  name: "game",
  path: "/docs/game.pgn",
  numGames: 3,
  metadata: { type: "game", tags: [] },
  lastModified: 0,
};
const other: FileMetadata = {
  type: "file",
  name: "other",
  path: "/docs/other.pgn",
  numGames: 1,
  metadata: { type: "puzzle", tags: [] },
  lastModified: 0,
};
/** A second file with the same name, nested one level down. */
const nested: FileMetadata = {
  type: "file",
  name: "game",
  path: "/docs/openings/game.pgn",
  numGames: 7,
  metadata: { type: "repertoire", tags: [] },
  lastModified: 0,
};
const directory: Directory = {
  type: "directory",
  name: "openings",
  path: "/docs/openings",
  children: [nested],
};

function rerenderPage(view: ReturnType<typeof render>) {
  view.rerender(
    <MantineProvider>
      <FilesPage />
    </MantineProvider>,
  );
}

function renderPage() {
  return render(
    <MantineProvider>
      <FilesPage />
    </MantineProvider>,
  );
}

function button(label: string) {
  return [...document.body.querySelectorAll("button")].find((b) => b.textContent === label)!;
}

/** The toolbar's two action icons carry no text, only a tooltip. */
function toolbarButtons() {
  return [...document.body.querySelectorAll("button")];
}

/** A Mantine Chip renders its checkbox as a sibling of the label. */
function chipInput(typeLabel: string) {
  return [...document.body.querySelectorAll("input[type='checkbox']")].find((input) =>
    input.parentElement?.textContent?.includes(typeLabel),
  ) as HTMLInputElement;
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  mocks.data = [file, other, directory];
  mocks.isLoading = false;
  mocks.error = undefined;
  mocks.mutate.mockResolvedValue(undefined);
  mocks.remove.mockResolvedValue(undefined);
  treeProps = undefined;
  selectedProps = undefined;
  createProps = undefined;
  createDirProps = undefined;
  editProps = undefined;
});

describe("FilesPage", () => {
  it("titles the page and offers the documents folder", () => {
    renderPage();

    expect(text(document.body)).toContain("Files.Title");
    expect(document.body.querySelector('[data-testid="open-folder"]')?.textContent).toBe("/docs");
  });

  it("waits for the directory before drawing the tree", () => {
    mocks.isLoading = true;
    mocks.data = undefined;
    renderPage();

    expect(text(document.body)).toContain("Common.Loading");
    expect(treeProps).toBeUndefined();
    // the create-directory modal is always mounted, the create-file one needs the entries
    expect(createDirProps).toBeDefined();
    expect(createProps).toBeUndefined();
  });

  it("reports a directory it could not read", () => {
    mocks.error = new Error("permission denied");
    renderPage();

    expect(text(document.body)).toContain("Files.LoadingFailed");
    expect(treeProps).toBeUndefined();
  });

  it("hands the entries to the tree with an empty filter", () => {
    renderPage();

    expect(treeProps?.files).toEqual([file, other, directory]);
    expect(treeProps?.filter).toBe("");
    expect(treeProps?.search).toBe("");
    expect(treeProps?.selectedFile).toBeNull();
    expect(treeProps?.refreshDirectory).toBe(mocks.mutate);
  });

  it("reports the search and the file-type filter", () => {
    renderPage();

    setInputValue(document.body.querySelector("input") as HTMLInputElement, "open");
    expect(treeProps?.search).toBe("open");

    click(chipInput("Files.FileType.Puzzle"));
    expect(treeProps?.filter).toBe("puzzle");
  });

  it("selects an entry and offers to edit a file", () => {
    renderPage();

    act(() => treeProps!.setSelectedFile(file));

    expect(selectedProps?.selected).toEqual(file);
    expect(editProps).toBeDefined();
    expect(editProps?.opened).toBe(false);
  });

  it("offers no edit modal for a directory", () => {
    renderPage();

    act(() => treeProps!.setSelectedFile(directory));

    expect(selectedProps?.selected).toEqual(directory);
    expect(editProps).toBeUndefined();
  });

  it("requests the delete of an entry from the tree", () => {
    renderPage();

    act(() => treeProps!.onRequestDelete(other));

    expect(selectedProps?.selected).toEqual(other);
    expect(document.body.querySelector('[data-testid="confirm-modal"]')).not.toBeNull();
  });

  it("deletes a file together with its metadata", async () => {
    renderPage();

    act(() => treeProps!.onRequestDelete(file));
    click(button("confirm"));
    await act(async () => {});

    expect(mocks.remove).toHaveBeenCalledWith("/docs/game.pgn");
    expect(mocks.remove).toHaveBeenCalledWith("/docs/game.info");
    expect(mocks.mutate).toHaveBeenCalled();
    expect(document.body.querySelector('[data-testid="confirm-modal"]')).toBeNull();
    expect(selectedProps?.selected).toBeNull();
  });

  it("deletes a directory recursively", async () => {
    renderPage();

    act(() => treeProps!.onRequestDelete(directory));
    click(button("confirm"));
    await act(async () => {});

    expect(mocks.remove).toHaveBeenCalledWith("/docs/openings", { recursive: true });
    expect(mocks.remove).toHaveBeenCalledTimes(1);
  });

  it("keeps the selection when the delete is cancelled", () => {
    renderPage();

    act(() => treeProps!.onRequestDelete(file));
    click(button("cancel"));

    expect(mocks.remove).not.toHaveBeenCalled();
    expect(document.body.querySelector('[data-testid="confirm-modal"]')).toBeNull();
    expect(selectedProps?.selected).toEqual(file);
  });

  it("opens the delete confirmation with the Delete key", () => {
    renderPage();

    act(() => treeProps!.setSelectedFile(file));
    keydown(document.body, "Delete");

    expect(document.body.querySelector('[data-testid="confirm-modal"]')).not.toBeNull();
  });

  it("does not reopen the confirmation once it is open", () => {
    renderPage();

    act(() => treeProps!.setSelectedFile(file));
    act(() => treeProps!.onRequestDelete(file));
    keydown(document.body, "Delete");

    expect(document.body.querySelectorAll('[data-testid="confirm-modal"]')).toHaveLength(1);
  });

  it("focuses the search field with mod+f", () => {
    renderPage();

    keydown(document.body, "f", { metaKey: true });

    expect(document.activeElement).toBe(document.body.querySelector("input"));
  });

  it("opens the create modals from the toolbar", () => {
    renderPage();

    expect(createProps?.opened).toBe(false);
    expect(createDirProps?.opened).toBe(false);

    const [createFile, createDirectory] = toolbarButtons();
    click(createFile);
    expect(createProps?.opened).toBe(true);

    click(createDirectory);
    expect(createDirProps?.opened).toBe(true);
  });

  it("follows the refreshed tree entry of the selection", () => {
    const view = renderPage();

    act(() => treeProps!.setSelectedFile(file));
    expect(selectedProps?.selected).toBe(file);

    // the refresh hands the page a different object for the same path
    const refreshed = { ...file };
    mocks.data = [refreshed, other, directory];
    rerenderPage(view);

    expect(selectedProps?.selected).toBe(refreshed);
  });

  it("drops the selection when its entry is gone", () => {
    const view = renderPage();

    act(() => treeProps!.setSelectedFile(file));
    expect(selectedProps?.selected).toEqual(file);

    mocks.data = [other];
    rerenderPage(view);

    expect(selectedProps?.selected).toBeNull();
  });

  it("resolves a selection to the entry nested in a directory", () => {
    mocks.data = [directory];
    renderPage();

    // a stale copy of the nested file, as the tree handed it over before the refresh
    const stale = { ...nested, numGames: 99 };
    act(() => treeProps!.setSelectedFile(stale));

    expect(selectedProps?.selected).toBe(nested);
  });

  it("starts the selected panel without games", () => {
    renderPage();

    act(() => treeProps!.setSelectedFile(file));

    expect(selectedProps?.games).toEqual(new Map());
    expect(selectedProps?.onEdit).toBeInstanceOf(Function);
  });
});

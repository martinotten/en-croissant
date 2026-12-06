import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import FileCard from "../FileCard";
import type { FileMetadata } from "../file";
import { act, click, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  readGames: vi.fn<(...args: unknown[]) => Promise<{ status: "ok"; data: string[] }>>(),
  openFile: vi.fn<(...args: unknown[]) => Promise<string>>(),
  navigate: vi.fn<(target: unknown) => void>(),
  /** The props the stubbed children were handed. */
  selector: [] as Record<string, unknown>[],
  previews: [] as string[],
}));

vi.mock("@/bindings", () => ({ commands: { readGames: mocks.readGames } }));
vi.mock("@/utils/files", () => ({ openFile: mocks.openFile }));
vi.mock("@tanstack/react-router", () => ({ useNavigate: () => mocks.navigate }));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
// GamePreview parses PGN and draws a board; GameSelector virtualises a list.
vi.mock("../../databases/GamePreview", () => ({
  default: ({ pgn }: { pgn: string }) => {
    mocks.previews.push(pgn);
    return <div data-testid="preview" />;
  },
}));
vi.mock("../../panels/info/GameSelector", () => ({
  default: (props: Record<string, unknown>) => {
    mocks.selector.push(props);
    return <div data-testid="selector" />;
  },
}));

const selected: FileMetadata = {
  type: "file",
  name: "master",
  path: "/docs/master.pgn",
  numGames: 2,
  metadata: { type: "game", tags: [] },
  lastModified: 0,
};

function renderCard(
  props: {
    selected?: FileMetadata;
    games?: Map<number, string>;
    setGames?: React.Dispatch<React.SetStateAction<Map<number, string>>>;
    toggleEditModal?: () => void;
  } = {},
) {
  const setGames =
    props.setGames ?? vi.fn<React.Dispatch<React.SetStateAction<Map<number, string>>>>();
  const toggleEditModal = props.toggleEditModal ?? vi.fn<() => void>();
  const view = render(
    <MantineProvider>
      <FileCard
        selected={props.selected ?? selected}
        games={props.games ?? new Map()}
        setGames={setGames}
        toggleEditModal={toggleEditModal}
      />
    </MantineProvider>,
  );
  return { ...view, setGames, toggleEditModal };
}

/** The card's two action icons carry a tooltip instead of a label. */
function actionIcons() {
  return [...document.body.querySelectorAll("button")];
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  mocks.readGames.mockResolvedValue({ status: "ok", data: ["1. e4 *"] });
  mocks.openFile.mockResolvedValue("");
  mocks.selector.length = 0;
  mocks.previews.length = 0;
});

describe("FileCard", () => {
  it("names the file and its type", () => {
    renderCard();

    expect(text(document.body)).toContain("master");
    expect(text(document.body)).toContain("Files.FileType.Game");
    expect(text(document.body)).toContain("Common.Games");
  });

  it("reads the first game of the file", async () => {
    renderCard();
    await act(async () => {});

    expect(mocks.readGames).toHaveBeenCalledWith("/docs/master.pgn", 0, 0);
    expect(mocks.previews).toEqual(["1. e4 *"]);
    expect(document.body.querySelector('[data-testid="selector"]')).not.toBeNull();
  });

  it("shows no game list or preview for a file without games", async () => {
    mocks.readGames.mockResolvedValue({ status: "ok", data: [] });
    renderCard();
    await act(async () => {});

    expect(document.body.querySelector('[data-testid="selector"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="preview"]')).toBeNull();
  });

  it("hands the loaded games to the selector", async () => {
    const games = new Map([[0, "White vs Black"]]);
    renderCard({ games });
    await act(async () => {});

    expect(mocks.selector.at(-1)).toMatchObject({
      games,
      path: "/docs/master.pgn",
      activePage: 0,
      total: 2,
    });
    expect(mocks.selector.at(-1)!.setGames).toBeInstanceOf(Function);
    expect(mocks.selector.at(-1)!.setPage).toBeInstanceOf(Function);
  });

  it("opens the first game", async () => {
    renderCard();
    await act(async () => {});

    click(actionIcons()[0]);
    await act(async () => {});

    expect(mocks.openFile).toHaveBeenCalledWith(
      selected,
      expect.any(Function),
      expect.any(Function),
      { gameNumber: 0, pgn: "1. e4 *" },
    );
    expect(mocks.navigate).toHaveBeenCalledWith({ to: "/" });
  });

  it("opens the game the selector moved to", async () => {
    renderCard();
    await act(async () => {});

    // the selector reports a new page, which reloads that game
    const setPage = mocks.selector.at(-1)!.setPage as (page: number) => void;
    mocks.readGames.mockResolvedValue({ status: "ok", data: ["1. d4 *"] });
    act(() => setPage(1));
    await act(async () => {});

    expect(mocks.readGames).toHaveBeenLastCalledWith("/docs/master.pgn", 1, 1);

    click(actionIcons()[0]);
    await act(async () => {});

    expect(mocks.openFile).toHaveBeenLastCalledWith(
      selected,
      expect.any(Function),
      expect.any(Function),
      { gameNumber: 1, pgn: "1. d4 *" },
    );
  });

  it("opens a file without games as an empty game", async () => {
    mocks.readGames.mockResolvedValue({ status: "ok", data: [] });
    renderCard();
    await act(async () => {});

    click(actionIcons()[0]);
    await act(async () => {});

    expect(mocks.openFile).toHaveBeenCalledWith(
      selected,
      expect.any(Function),
      expect.any(Function),
      {
        gameNumber: 0,
        pgn: "",
      },
    );
  });

  it("opens the metadata editor", () => {
    const { toggleEditModal } = renderCard();

    click(actionIcons()[1]);

    expect(toggleEditModal).toHaveBeenCalled();
  });

  it("restarts at the first game when another file is selected", async () => {
    const other: FileMetadata = { ...selected, name: "other", path: "/docs/other.pgn" };
    const view = renderCard();
    await act(async () => {});

    act(() => (mocks.selector.at(-1)!.setPage as (page: number) => void)(1));
    await act(async () => {});
    expect(mocks.readGames).toHaveBeenLastCalledWith("/docs/master.pgn", 1, 1);

    view.rerender(
      <MantineProvider>
        <FileCard
          selected={other}
          games={new Map()}
          setGames={() => {}}
          toggleEditModal={() => {}}
        />
      </MantineProvider>,
    );
    await act(async () => {});

    expect(mocks.readGames).toHaveBeenLastCalledWith("/docs/other.pgn", 0, 0);
  });

  it("counts the games of the file", () => {
    renderCard();

    // the two action icons are labelled by a tooltip, never by text
    expect(actionIcons()).toHaveLength(2);
    expect(text(document.body)).toContain("2");
  });
});

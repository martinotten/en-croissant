import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import GameInfo from "@/components/common/GameInfo";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import type { GameHeaders } from "@/domain/game/headers";
import { createTreeStore, type TreeStore } from "@/state/store/tree";
import { click, render, setInputValue, text } from "@/tests/harness";

vi.mock("@/components/databases/FideInfo", () => ({
  default: ({ opened, name }: { opened: boolean; name: string }) => (
    <div>{opened ? `fide:${name}` : "fide-closed"}</div>
  ),
}));

function headers(overrides: Partial<GameHeaders> = {}): GameHeaders {
  return {
    id: 1,
    fen: "",
    event: "",
    site: "",
    white: "",
    black: "",
    result: "*",
    ...overrides,
  };
}

function mount(
  overrides: Partial<GameHeaders> = {},
  {
    editable = false,
    simplified = false,
    changeTitle,
  }: { editable?: boolean; simplified?: boolean; changeTitle?: (title: string) => void } = {},
) {
  localStorage.clear();
  const treeStore: TreeStore | null = editable ? createTreeStore() : null;
  treeStore?.setState({ headers: headers(overrides) });

  const { container } = render(
    <MantineProvider>
      {treeStore ? (
        <TreeStateContext.Provider value={treeStore}>
          <GameInfo
            headers={headers(overrides)}
            changeTitle={changeTitle}
            simplified={simplified}
          />
        </TreeStateContext.Provider>
      ) : (
        <GameInfo headers={headers(overrides)} simplified={simplified} />
      )}
    </MantineProvider>,
  );

  return { container, treeStore };
}

function input(container: HTMLElement, placeholder: string) {
  return container.querySelector(`input[placeholder="${placeholder}"]`) as HTMLInputElement | null;
}

test("shows unknown players when the names are missing", () => {
  const { container } = mount();

  const visible = text(container);
  expect(visible).toContain("Fen.White");
  expect(visible).toContain("Fen.Black");
  expect(visible.match(/Common.Unknown/g)).toHaveLength(2);
});

test("drops placeholder names and ratings", () => {
  const { container } = mount({ white: "?", black: "...", white_elo: null });

  const visible = text(container);
  expect(visible).not.toContain("?");
  expect(visible.match(/Common.Unknown/g)).toHaveLength(2);
});

test("labels an unknown rating", () => {
  const { container } = mount({ white_elo: 0, black_elo: 2400 });

  const visible = text(container);
  expect(visible).toContain("Unrated");
  expect(visible).toContain("2400");
});

test("writes the result with an en dash", () => {
  const { container } = mount({ result: "1-0" });

  expect(text(container)).toContain("1–0");
});

test("writes a draw as halves", () => {
  const { container } = mount({ result: "1/2-1/2" });

  expect(text(container)).toContain("½–½");
});

test("links a lichess game to the site name", () => {
  const { container } = mount({ site: "https://lichess.org/abcd1234" });

  const link = container.querySelector("a");
  expect(link?.textContent).toBe("Lichess");
  expect(link?.getAttribute("href")).toBe("https://lichess.org/abcd1234");
});

test("links a chess.com game to the site name", () => {
  const { container } = mount({ site: "https://www.chess.com/game/live/1" });

  expect(container.querySelector("a")?.textContent).toBe("Chess.com");
});

test("shows a foreign site as written", () => {
  const { container } = mount({ site: "Somewhere" });

  expect(container.querySelector("a")).toBeNull();
  expect(text(container)).toContain("Somewhere");
});

test("leaves out dashes used as round numbers", () => {
  const { container } = mount({ round: "—" });

  expect(text(container)).not.toContain("Round");
});

test("shows the round and date of a finished game", () => {
  const { container } = mount({ round: "3", date: "2024.05.01" });

  const visible = text(container);
  expect(visible).toContain("Round");
  expect(visible).toContain("3");
  expect(visible).toContain("2024.05.01");
});

test("hides the metadata block when everything is empty", () => {
  const { container } = mount({ event: "?", site: "?", date: null, round: null });

  expect(container.querySelector("a")).toBeNull();
  expect(text(container)).not.toContain("Round");
});

test("edits the player names", () => {
  const { container, treeStore } = mount({ white: "Alice" }, { editable: true });

  setInputValue(input(container, "Common.Unknown") as HTMLInputElement, "Bob");

  expect(treeStore?.getState().headers.white).toBe("Bob");
});

test("stores an unrated player as zero", () => {
  const { container, treeStore } = mount({}, { editable: true });

  setInputValue(input(container, "Unknown ELO") as HTMLInputElement, "unrated");

  expect(treeStore?.getState().headers.white_elo).toBe(0);
});

test("clears a rating when the field is emptied", () => {
  const { container, treeStore } = mount({ white_elo: 2400 }, { editable: true });

  setInputValue(input(container, "Unknown ELO") as HTMLInputElement, "");

  expect(treeStore?.getState().headers.white_elo).toBeUndefined();
});

test("stores a typed rating as a number", () => {
  const { container, treeStore } = mount({}, { editable: true });

  setInputValue(input(container, "Unknown ELO") as HTMLInputElement, "2100");

  expect(treeStore?.getState().headers.white_elo).toBe(2100);
});

test("shows the unrated placeholder for a zero rating", () => {
  const { container } = mount({ white_elo: 0 }, { editable: true });

  expect((input(container, "Unknown ELO") as HTMLInputElement).value).toBe("Unrated");
});

test("edits the event and reports the new title", () => {
  const changeTitle = vi.fn<(title: string) => void>();
  const { container, treeStore } = mount({}, { editable: true, changeTitle });

  setInputValue(input(container, "Unknown Event") as HTMLInputElement, "Club Night");

  expect(treeStore?.getState().headers.event).toBe("Club Night");
  expect(changeTitle).toHaveBeenCalledWith("Club Night");
});

test("opens the fide card for a clicked player", () => {
  const { container } = mount({ white: "Alice" });

  const player = container.querySelector("[class*='playerLabel']") as HTMLButtonElement;
  click(player);

  expect(text(container)).toContain("fide:Alice");
});

test("describes who the opening is for, in a simplified header", () => {
  const { container } = mount({ event: "Italian" }, { simplified: true });

  const visible = text(container);
  expect(visible).toContain("GameInfo.OpeningFor");
  expect(visible).not.toContain("Fen.Black");
});

test("switches the opening side through the orientation select", () => {
  const { container, treeStore } = mount({}, { editable: true, simplified: true });

  const select = container.querySelector("input[readonly]") as HTMLInputElement;
  select.dispatchEvent(new MouseEvent("mousedown", { bubbles: true }));

  const black = [...document.querySelectorAll("[role='option']")].find((option) =>
    option.textContent?.includes("Fen.Black"),
  ) as HTMLElement;
  expect(black).toBeDefined();
  black.dispatchEvent(new MouseEvent("click", { bubbles: true }));

  expect(treeStore?.getState().headers.orientation).toBe("black");
});

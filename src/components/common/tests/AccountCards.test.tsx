import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { expect, test, vi } from "vitest";
import AccountCards from "@/components/common/AccountCards";
import { sessionsAtom } from "@/state/atoms/accounts";
import type { Session } from "@/utils/session";
import { click, flush, render, setInputValue, text, waitFor } from "@/tests/harness";

const getLichessAccount = vi.hoisted(() =>
  vi.fn<(args: { token?: string; username: string }) => Promise<unknown>>(),
);
const getChessComAccount = vi.hoisted(() => vi.fn<(username: string) => Promise<unknown>>());

vi.mock("@/utils/lichess/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/lichess/api")>()),
  getLichessAccount,
}));
vi.mock("@/utils/chess.com/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/chess.com/api")>()),
  getChessComAccount,
}));
vi.mock("@/components/home/AccountCard", () => ({
  AccountCard: ({
    title,
    total,
    logout,
    reload,
    stats,
    database,
  }: {
    title: string;
    total: number;
    logout: () => void;
    reload: () => void;
    stats: { label: string; value: number }[];
    database: { filename: string } | null;
  }) => (
    <div>
      <span>{`card:${title}`}</span>
      <span>{`total:${total}`}</span>
      <span>{`db:${database ? database.filename : "none"}`}</span>
      {stats.map((stat) => (
        <span key={stat.label}>{`stat:${stat.label}=${stat.value}`}</span>
      ))}
      <button type="button" onClick={logout}>
        {`logout:${title}`}
      </button>
      <button type="button" onClick={reload}>
        {`reload:${title}`}
      </button>
    </div>
  ),
}));
vi.mock("@/components/home/EmptyAccounts", () => ({
  EmptyAccounts: ({ onAddAccount }: { onAddAccount: () => void }) => (
    <button type="button" onClick={onAddAccount}>
      no-accounts
    </button>
  ),
}));

function lichessSession(
  username: string,
  perfs: Record<string, { games: number; rating: number; prog: number }> = {},
): Session {
  return {
    player: username,
    updatedAt: 1,
    lichess: {
      username,
      accessToken: "token",
      account: { id: username, username, perfs } as never,
    },
  };
}

function chessComSession(username: string, stats: Record<string, unknown> = {}): Session {
  return {
    player: username,
    updatedAt: 2,
    chessCom: { username, stats: stats as never },
  };
}

function mount(sessions: Session[], databases: { filename: string }[] = []) {
  localStorage.clear();
  const store = createStore();
  store.set(sessionsAtom, sessions);
  const setDatabases = vi.fn<(action: unknown) => void>();
  const onAddAccount = vi.fn<() => void>();

  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <AccountCards
          databases={databases as never}
          setDatabases={setDatabases as never}
          onAddAccount={onAddAccount}
        />
      </Provider>
    </MantineProvider>,
  );

  return { store, container, setDatabases, onAddAccount };
}

function button(container: HTMLElement, label: string) {
  return [...container.querySelectorAll("button")].find((candidate) =>
    (candidate.textContent ?? "").includes(label),
  ) as HTMLButtonElement;
}

test("invites the user to add an account when there is none", () => {
  const { container, onAddAccount } = mount([]);

  click(button(container, "no-accounts"));

  expect(onAddAccount).toHaveBeenCalledTimes(1);
});

test("groups the sessions of one player together", () => {
  const { container } = mount([
    lichessSession("Alice", { blitz: { games: 10, rating: 1500, prog: 12 } }),
    chessComSession("Alice"),
  ]);

  expect(text(container).match(/card:Alice/g)).toHaveLength(2);
  expect(text(container)).toContain("stat:blitz=1500");
  // one header (and one remove button) for the player, not one per session
  expect(container.querySelectorAll("[aria-label='Remove player']")).toHaveLength(1);
  expect(container.querySelectorAll("[aria-label='Rename player']")).toHaveLength(1);
});

test("counts every lichess speed as one game total", () => {
  const { container } = mount([
    lichessSession("Alice", {
      bullet: { games: 3, rating: 1200, prog: 1 },
      blitz: { games: 4, rating: 1500, prog: 2 },
      rapid: { games: 5, rating: 1700, prog: 3 },
    }),
  ]);

  expect(text(container)).toContain("total:12");
});

test("sums the chess.com win, loss and draw records", () => {
  const { container } = mount([
    chessComSession("Bob", {
      chess_blitz: { last: { rating: 1600 }, record: { win: 2, loss: 3, draw: 1 } },
    }),
  ]);

  expect(text(container)).toContain("total:6");
});

test("links a session to its downloaded database", () => {
  const { container } = mount([lichessSession("Alice")], [{ filename: "Alice_lichess.duckdb" }]);

  expect(text(container)).toContain("db:Alice_lichess.duckdb");
});

test("renames the player of all their sessions", () => {
  const { store, container } = mount([lichessSession("Alice")]);

  click(container.querySelector("[aria-label='Rename player']") as HTMLElement);
  setInputValue(container.querySelector("input") as HTMLInputElement, "Alicia");
  click(container.querySelector("[aria-label='Save player name']") as HTMLElement);

  expect(store.get(sessionsAtom).every((session) => session.player === "Alicia")).toBe(true);
});

test("removes every session of a deleted player", () => {
  const { store, container } = mount([lichessSession("Alice"), chessComSession("Bob")]);

  const aliceBlock = [...container.querySelectorAll("[aria-label='Remove player']")].find(
    (button) => button.closest("[class*='mantine-Stack-root']")?.textContent?.includes("Alice"),
  ) as HTMLElement;
  click(aliceBlock);

  expect(store.get(sessionsAtom).map((session) => session.player)).toEqual(["Bob"]);
});

test("logs out a single lichess account", () => {
  const { store, container } = mount([lichessSession("Alice"), lichessSession("Bob")]);

  click(button(container, "logout:Alice"));

  expect(store.get(sessionsAtom).map((session) => session.player)).toEqual(["Bob"]);
  expect(text(container)).not.toContain("card:Alice");
  expect(text(container)).toContain("card:Bob");
});

test("refreshes a lichess account from the api", async () => {
  getLichessAccount.mockResolvedValue({
    id: "Alice",
    username: "Alice",
    perfs: { blitz: { games: 10, rating: 1800, prog: 5 } },
  });
  const { store, container } = mount([lichessSession("Alice")]);

  click(button(container, "reload:Alice"));

  const session = () => store.get(sessionsAtom)[0];
  await waitFor(() => expect(session()?.lichess?.account.perfs?.blitz?.rating).toBe(1800));
  expect(getLichessAccount).toHaveBeenCalledWith({ token: "token", username: "Alice" });
  expect(session()?.updatedAt).not.toBe(1);
});

test("keeps the session when the lichess refresh fails", async () => {
  getLichessAccount.mockResolvedValue(null);
  const { store, container } = mount([lichessSession("Alice")]);

  click(button(container, "reload:Alice"));

  await waitFor(() => expect(getLichessAccount).toHaveBeenCalled());
  await flush();
  expect(store.get(sessionsAtom)).toHaveLength(1);
  expect(store.get(sessionsAtom)[0]?.updatedAt).toBe(1);
  expect(store.get(sessionsAtom)[0]?.lichess?.account).toBeDefined();
});

test("refreshes a chess.com account from the api", async () => {
  getChessComAccount.mockResolvedValue({ chess_blitz: { last: { rating: 1700 } } });
  const { store, container } = mount([chessComSession("Bob")]);

  click(button(container, "reload:Bob"));

  await waitFor(() => expect(store.get(sessionsAtom)[0]?.updatedAt).not.toBe(2));
  expect(getChessComAccount).toHaveBeenCalledWith("Bob");
  expect(store.get(sessionsAtom)[0]?.chessCom?.stats).toEqual({
    chess_blitz: { last: { rating: 1700 } },
  });
});

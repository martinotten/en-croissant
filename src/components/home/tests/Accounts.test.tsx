import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { beforeEach, expect, test, vi } from "vitest";
import Accounts from "@/components/home/Accounts";
import { sessionsAtom } from "@/state/atoms/accounts";
import type { LichessAccount } from "@/utils/lichess/api";
import type { Session } from "@/utils/session";
import { click, flush, render, setInputValue, text, waitFor } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  databases: undefined as unknown[] | undefined,
  mutate: vi.fn<(update: unknown, options?: unknown) => void>(),
  listen:
    vi.fn<(name: string, handler: (event: { payload: string }) => void) => Promise<() => void>>(),
  accessTokenHandler: undefined as ((event: { payload: string }) => void) | undefined,
  authenticate: vi.fn<(username: string) => Promise<unknown>>(),
  getChessComAccount: vi.fn<(username: string) => Promise<unknown>>(),
  getLichessAccount: vi.fn<(options: { username?: string; token?: string }) => Promise<unknown>>(),
  accountCardsProps: undefined as Record<string, unknown> | undefined,
}));

vi.mock("swr", () => ({ default: () => ({ data: mocks.databases, mutate: mocks.mutate }) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: mocks.listen }));
vi.mock("@/bindings", () => ({ commands: { authenticate: mocks.authenticate } }));
vi.mock("@/utils/chess.com/api", () => ({ getChessComAccount: mocks.getChessComAccount }));
vi.mock("@/utils/lichess/api", () => ({ getLichessAccount: mocks.getLichessAccount }));
vi.mock("../../common/AccountCards", async () => {
  const { createElement } = await import("react");
  return {
    default: (props: Record<string, unknown>) => {
      mocks.accountCardsProps = props;
      return createElement("div", { "data-testid": "account-cards" });
    },
  };
});
vi.mock("../../common/GenericCard", () => ({
  default: ({ id, setSelected }: { id: string; setSelected: () => void }) => (
    <div data-testid={`generic-card-${id}`} onClick={setSelected} />
  ),
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

function mount(sessions: Session[] = []) {
  const store = createStore();
  store.set(sessionsAtom, sessions);
  const rendered = render(
    <MantineProvider>
      <Provider store={store}>
        <Accounts />
      </Provider>
    </MantineProvider>,
  );
  return { store, ...rendered };
}

// The modal portals to the body; its inputs appear in DOM order: the player
// autocomplete, the username field, then the (lichess-only) login checkbox.
const modalInputs = () => [...document.body.querySelectorAll("input")];
const submitButton = () =>
  [...document.body.querySelectorAll("button")].find(
    (button) => button.textContent === "Common.Add",
  ) as HTMLButtonElement;

// Mantine mounts modal portal content on a later macrotask; waiting for a
// piece of the form is the deterministic way to let it land.
const modalOpen = () =>
  waitFor(() => {
    expect(text(document.body)).toContain("Home.Accounts.PlayerName");
  });

async function openModal() {
  (mocks.accountCardsProps as { onAddAccount: () => void }).onAddAccount();
  await modalOpen();
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.databases = undefined;
  mocks.accountCardsProps = undefined;
  mocks.accessTokenHandler = undefined;
  mocks.listen.mockImplementation((_name, handler) => {
    mocks.accessTokenHandler = handler;
    return Promise.resolve(vi.fn());
  });
  mocks.getLichessAccount.mockResolvedValue(null);
  mocks.getChessComAccount.mockResolvedValue(null);
  localStorage.clear();
  sessionStorage.clear();
});

test("passes the databases to AccountCards and hides the add button without sessions", () => {
  mocks.databases = [{ title: "db" }];
  const { container } = mount([]);
  expect(container.querySelector('[data-testid="account-cards"]')).not.toBeNull();
  expect((mocks.accountCardsProps as { databases: unknown[] }).databases).toEqual([
    { title: "db" },
  ]);
  expect(text(container)).not.toContain("Home.Accounts.Add");

  // The card's setDatabases wrapper forwards updates through SWR's mutate.
  (mocks.accountCardsProps as { setDatabases: (update: unknown) => void }).setDatabases([
    { title: "x" },
  ]);
  expect(mocks.mutate).toHaveBeenCalledWith(expect.any(Function), { revalidate: false });
});

test("opens the add-account modal from the sessions add button", async () => {
  const { container } = mount([{ player: "moriana", updatedAt: 1 }]);
  const add = [...container.querySelectorAll("button")].find(
    (button) => button.textContent === "Home.Accounts.Add",
  ) as HTMLButtonElement;
  click(add);
  await modalOpen();
  expect(text(document.body)).toContain("Home.Accounts.PlayerName");
});

test("adds a lichess session without browser login", async () => {
  mocks.getLichessAccount.mockResolvedValue({
    id: "moriana",
    username: "moriana",
  } as LichessAccount);
  const { store } = mount();
  await openModal();
  const inputs = modalInputs();
  setInputValue(inputs[1], "moriana");
  click(submitButton());
  await flush();
  expect(mocks.getLichessAccount).toHaveBeenCalledWith({ username: "moriana" });
  const sessions = store.get(sessionsAtom);
  expect(sessions).toHaveLength(1);
  expect(sessions[0]).toMatchObject({
    player: "moriana",
    lichess: { username: "moriana", account: { username: "moriana" } },
  });
});

test("replaces a session with the same username", async () => {
  mocks.getLichessAccount.mockResolvedValue({
    id: "moriana",
    username: "moriana",
  } as LichessAccount);
  const { store } = mount([
    {
      lichess: {
        username: "moriana",
        account: { id: "moriana", username: "moriana" } as LichessAccount,
      },
      player: "old",
      updatedAt: 0,
    },
  ]);
  await openModal();
  const inputs = modalInputs();
  setInputValue(inputs[1], "moriana");
  click(submitButton());
  await flush();
  const sessions = store.get(sessionsAtom);
  expect(sessions).toHaveLength(1);
  expect(sessions[0].player).toBe("moriana");
});

test("adds a chess.com session after switching the website card", async () => {
  mocks.getChessComAccount.mockResolvedValue({ user: { username: "hikaru" } });
  const { store } = mount();
  await openModal();
  click(document.body.querySelector('[data-testid="generic-card-chesscom"]') as Element);
  // The browser-login checkbox is lichess-only.
  expect(document.body.querySelector('input[type="checkbox"]')).toBeNull();
  const inputs = modalInputs();
  setInputValue(inputs[1], "hikaru");
  click(submitButton());
  await flush();
  expect(mocks.getChessComAccount).toHaveBeenCalledWith("hikaru");
  const sessions = store.get(sessionsAtom);
  expect(sessions).toHaveLength(1);
  expect(sessions[0]).toMatchObject({
    player: "hikaru",
    chessCom: { username: "hikaru", stats: { user: { username: "hikaru" } } },
  });
});

test("browser login delegates to the tauri command and stashes the alias", async () => {
  const { store } = mount();
  await openModal();
  const inputs = modalInputs();
  setInputValue(inputs[0], "Me");
  setInputValue(inputs[1], "moriana");
  click(inputs[2]);
  click(submitButton());
  await flush();
  expect(mocks.authenticate).toHaveBeenCalledWith("moriana");
  expect(mocks.getLichessAccount).not.toHaveBeenCalled();
  expect(sessionStorage.getItem("lichess_player_alias")).toBe("Me");
  expect(store.get(sessionsAtom)).toHaveLength(0);
});

test("the access_token event adds the session with the stashed alias", async () => {
  sessionStorage.setItem("lichess_player_alias", "Me");
  mocks.getLichessAccount.mockResolvedValue({
    id: "moriana",
    username: "moriana",
  } as LichessAccount);
  const { store } = mount();
  expect(mocks.listen).toHaveBeenCalledWith("access_token", expect.any(Function));
  await mocks.accessTokenHandler!({ payload: "tok" });
  await flush();
  expect(mocks.getLichessAccount).toHaveBeenCalledWith({ token: "tok" });
  const sessions = store.get(sessionsAtom);
  expect(sessions).toHaveLength(1);
  expect(sessions[0]).toMatchObject({
    player: "Me",
    lichess: { accessToken: "tok", username: "moriana" },
  });
  expect(sessionStorage.getItem("lichess_player_alias")).toBeNull();
});

test("a missing account adds nothing", async () => {
  const { store } = mount();
  await openModal();
  const inputs = modalInputs();
  setInputValue(inputs[1], "unknown");
  click(submitButton());
  await flush();
  expect(mocks.getLichessAccount).toHaveBeenCalledWith({ username: "unknown" });
  expect(store.get(sessionsAtom)).toHaveLength(0);
});

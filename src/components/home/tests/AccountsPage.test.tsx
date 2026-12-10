import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { beforeEach, expect, test, vi } from "vitest";
import AccountsPage from "@/components/home/AccountsPage";
import { sessionsAtom } from "@/state/atoms/accounts";
import { render } from "@/tests/harness";

// The two panels have their own coverage story; here they are the seams the
// page toggles (same pattern as FilesPage.test.tsx).
vi.mock("../Accounts", () => ({
  default: () => <div data-testid="accounts" />,
}));
vi.mock("../Databases", () => ({
  default: () => <div data-testid="databases" />,
}));

function mount(sessions: { player: string; updatedAt: number }[]) {
  const store = createStore();
  store.set(sessionsAtom, sessions);
  return {
    store,
    ...render(
      <MantineProvider>
        <Provider store={store}>
          <AccountsPage />
        </Provider>
      </MantineProvider>,
    ),
  };
}

beforeEach(() => {
  localStorage.clear();
});

test("shows only the accounts panel without sessions", () => {
  const { container } = mount([]);
  expect(container.querySelector('[data-testid="accounts"]')).not.toBeNull();
  expect(container.querySelector('[data-testid="databases"]')).toBeNull();
});

test("adds the databases panel once a session exists", () => {
  const { container } = mount([{ player: "moria", updatedAt: 1 }]);
  expect(container.querySelector('[data-testid="accounts"]')).not.toBeNull();
  expect(container.querySelector('[data-testid="databases"]')).not.toBeNull();
});

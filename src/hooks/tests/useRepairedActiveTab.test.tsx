import { createStore, Provider } from "jotai";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { beforeEach, expect, it, vi } from "vitest";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { useRepairedActiveTab } from "../useRepairedActiveTab";

// the zod-storage catch path calls warn() without awaiting it; the Tauri
// runtime is absent in jsdom
vi.mock("@tauri-apps/plugin-log", () => ({ warn: vi.fn<(message: string) => void>() }));

function Harness() {
  useRepairedActiveTab();
  return null;
}

beforeEach(() => {
  sessionStorage.clear();
});

it("re-pairs a dangling active id after the corrupted-tabs boot", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  // the reset path persistedAtoms.session.test.ts pins: invalid "tabs"
  // content mints [firstTab] with a fresh id while "activeTab" keeps the
  // last session's id — the hook must re-pair, not wait for a tab click.
  sessionStorage.setItem("tabs", `[{"foo":1}]`);
  sessionStorage.setItem("activeTab", JSON.stringify("stale-id"));

  const store = createStore();
  const container = document.createElement("div");
  const root = createRoot(container);

  try {
    await act(async () => {
      root.render(
        <Provider store={store}>
          <Harness />
        </Provider>,
      );
    });

    const tabs = store.get(tabsAtom);
    expect(tabs).toHaveLength(1);
    expect(tabs[0].name).toBe("Tab.NewTab");
    expect(store.get(activeTabAtom)).toBe(tabs[0].value);
  } finally {
    await act(async () => root.unmount());
    vi.unstubAllGlobals();
    sessionStorage.clear();
  }
});

it("leaves a paired active id untouched", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const store = createStore();
  const tabs = store.get(tabsAtom);
  store.set(tabsAtom, tabs);
  store.set(activeTabAtom, tabs[0].value);

  const container = document.createElement("div");
  const root = createRoot(container);

  try {
    await act(async () => {
      root.render(
        <Provider store={store}>
          <Harness />
        </Provider>,
      );
    });

    expect(store.get(activeTabAtom)).toBe(tabs[0].value);
  } finally {
    await act(async () => root.unmount());
    vi.unstubAllGlobals();
    sessionStorage.clear();
  }
});

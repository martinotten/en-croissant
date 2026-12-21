import { Chessground as NativeChessground } from "@lichess-org/chessground";
import type { Config } from "@lichess-org/chessground/config";
import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { createRef } from "react";
import { beforeEach, expect, test, vi } from "vitest";
import { Chessground, type ChessgroundRef, pieceAnimation } from "@/chessground/Chessground";
import {
  boardImageAtom,
  moveMethodAtom,
  pieceAnimationAtom,
} from "@/state/atoms/preferences/board";
import { act, render } from "@/tests/harness";

const fakeApi = vi.hoisted(() => ({
  state: {
    dom: { bounds: { clear: vi.fn<() => void>() } },
    draggable: { current: undefined },
    drawable: { current: undefined },
  },
  set: vi.fn<(config: unknown) => void>(),
  getFen: vi.fn<() => string>(() => "8/8/8/8/8/8/8/8 w - - 0 1"),
  playPremove: vi.fn<() => boolean>(() => true),
  cancelPremove: vi.fn<() => void>(),
}));

vi.mock("@lichess-org/chessground", () => ({
  Chessground: vi.fn<(element: HTMLElement, config: Config) => typeof fakeApi>(() => fakeApi),
}));

// The board preferences are `atomWithStorage`, so one test can leak values into
// the next through localStorage.
beforeEach(() => {
  localStorage.clear();
});

function mount(options: { withRef?: boolean } = {}) {
  const store = createStore();
  const setBoardFen = vi.fn<(fen: string) => void>();
  const ref = createRef<ChessgroundRef>();
  const rendered = render(
    <MantineProvider>
      <Provider store={store}>
        <Chessground fen="8/8/8/8/8/8/8/8 w - - 0 1" setBoardFen={setBoardFen} ref={ref} />
      </Provider>
    </MantineProvider>,
  );
  return { ...rendered, store, setBoardFen, ref, ...options };
}

test("pieceAnimation turns animation off for the none speed or a disabled config", () => {
  expect(pieceAnimation("none", undefined)).toEqual({ enabled: false, duration: 0 });
  expect(pieceAnimation("fast", { enabled: false })).toEqual({ enabled: false, duration: 120 });
  expect(pieceAnimation("slow", undefined)).toEqual({ enabled: true, duration: 400 });
});

test("mounts the native board on the box element", () => {
  const { container } = mount();
  const element = container.querySelector("div") as HTMLElement;

  expect(NativeChessground).toHaveBeenCalledTimes(1);
  const call = vi.mocked(NativeChessground).mock.calls[0];
  if (!call) throw new Error("native chessground was never mounted");
  const [target, config] = call;
  if (!config) throw new Error("native chessground was mounted without a config");
  expect(target).toBe(element);
  expect(config.addDimensionsCssVarsTo).toBe(element);
  expect(config.draggable?.enabled).toBe(true);
  expect(config.selectable?.enabled).toBe(true);
  expect(config.animation).toEqual({ enabled: true, duration: 200 });
});

test("applies the configured move method and animation speed", () => {
  const store = createStore();
  store.set(moveMethodAtom, "select");
  store.set(pieceAnimationAtom, "none");
  render(
    <MantineProvider>
      <Provider store={store}>
        <Chessground fen="8/8/8/8/8/8/8/8 w - - 0 1" />
      </Provider>
    </MantineProvider>,
  );

  const config = vi.mocked(NativeChessground).mock.lastCall?.[1];
  expect(config?.draggable?.enabled).toBe(false);
  expect(config?.selectable?.enabled).toBe(true);
  expect(config?.animation).toEqual({ enabled: false, duration: 0 });
});

test("reports fen changes back through setBoardFen", () => {
  const { setBoardFen } = mount();
  const config = vi.mocked(NativeChessground).mock.lastCall?.[1];

  config?.events?.change?.();

  expect(setBoardFen).toHaveBeenCalledWith(fakeApi.getFen());
});

test("exposes premove controls on the ref", () => {
  const { ref } = mount();

  expect(ref.current?.playPremove()).toBe(true);
  ref.current?.cancelPremove();

  expect(fakeApi.playPremove).toHaveBeenCalled();
  expect(fakeApi.cancelPremove).toHaveBeenCalled();
});

test("falls back to the default coordinate colours for unknown boards", () => {
  const store = createStore();
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <Chessground fen="8/8/8/8/8/8/8/8 w - - 0 1" />
      </Provider>
    </MantineProvider>,
  );
  // The storage schema normalises unknown board names to the default when the
  // atom reads from storage on mount, so change the board afterwards — the
  // way BoardSelect does while the board is mounted.
  act(() => {
    store.set(boardImageAtom, "custom-board.png");
  });
  const element = container.querySelector("div") as HTMLElement;

  expect(element.style.getPropertyValue("--board-coord-color-white")).toBe(
    "rgba(255, 255, 255, 0.8)",
  );
  expect(element.style.getPropertyValue("--board-image")).toBe("url('/board/custom-board.png')");
});

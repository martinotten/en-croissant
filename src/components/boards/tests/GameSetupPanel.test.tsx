import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { beforeEach, expect, test, vi } from "vitest";
import GameSetupPanel from "@/components/boards/GameSetupPanel";
import { ms } from "@/domain/time/timeControl";
import {
  gameInputColorAtom,
  gameOpeningBookEnabledAtom,
  gameOpeningBookMaxPlyAtom,
  gameOpeningBookPathAtom,
  gamePlayer1SettingsAtom,
  gamePlayer2SettingsAtom,
  gameSameTimeControlAtom,
} from "@/state/atoms/game";
import { click, render, setInputValue, text } from "@/tests/harness";
import { act } from "@/tests/harness";

vi.mock("@/components/boards/EnginesSelect", () => ({
  EnginesSelect: () => <button data-testid="engines-select">engines</button>,
}));
vi.mock("@/components/panels/analysis/EngineSettingsForm", () => ({
  default: () => <div data-testid="settings-form" />,
}));
vi.mock("@/components/common/GoModeInput", () => ({
  default: () => <div data-testid="go-mode-input" />,
}));
vi.mock("@/components/common/TimeInput", () => ({
  default: () => <button data-testid="time-input">time</button>,
}));
const openMock = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/plugin-dialog", () => ({ open: openMock }));

function mount(options: { invalidPosition?: boolean; startGame?: () => void } = {}) {
  const jotai = createStore();
  const startGame = options.startGame ?? vi.fn();
  const rendered = render(
    <MantineProvider>
      <Provider store={jotai}>
        <GameSetupPanel invalidPosition={options.invalidPosition ?? false} startGame={startGame} />
      </Provider>
    </MantineProvider>,
  );
  return { ...rendered, jotai, startGame };
}

function inputByLabel(container: HTMLElement, label: string, kind = "checkbox"): HTMLInputElement {
  const label_ = Array.from(container.querySelectorAll("label")).find((l) =>
    l.textContent?.includes(label),
  );
  if (!label_) throw new Error(`label "${label}" not found`);
  const for_ = label_.getAttribute("for");
  if (for_) {
    const byId = container.querySelector<HTMLInputElement>(`#${for_}`);
    if (byId) return byId;
  }
  const sibling = label_.parentElement?.querySelector<HTMLInputElement>(
    kind === "checkbox" ? "input[type=checkbox]" : "input",
  );
  if (sibling) return sibling;
  throw new Error(`input for "${label}" not found`);
}

function checkboxByLabel(container: HTMLElement, label: string): HTMLInputElement {
  return inputByLabel(container, label, "checkbox");
}

beforeEach(() => {
  localStorage.clear();
  openMock.mockReset().mockResolvedValue("/books/main.pgn");
});

test("colour selector cycles white → black → random → white", () => {
  const { container, jotai } = mount();

  const exchange = Array.from(container.querySelectorAll("button")).find((b) =>
    b.querySelector("svg"),
  ) as HTMLButtonElement;

  click(exchange);
  expect(jotai.get(gameInputColorAtom)).toBe("black");
  click(exchange);
  expect(jotai.get(gameInputColorAtom)).toBe("random");
  click(exchange);
  expect(jotai.get(gameInputColorAtom)).toBe("white");
});

test("start button is disabled for an invalid position and calls startGame otherwise", () => {
  const { container, startGame } = mount({ invalidPosition: true });

  const start = Array.from(container.querySelectorAll("button")).find((b) =>
    b.textContent?.includes("Board.Opponent.StartGame"),
  ) as HTMLButtonElement;
  expect(start.disabled).toBe(true);
  click(start);
  expect(startGame).not.toHaveBeenCalled();

  const valid = mount({ invalidPosition: false });
  const start2 = Array.from(valid.container.querySelectorAll("button")).find((b) =>
    b.textContent?.includes("Board.Opponent.StartGame"),
  ) as HTMLButtonElement;
  expect(start2.disabled).toBe(false);
  click(start2);
  expect(valid.startGame).toHaveBeenCalledTimes(1);
});

test("same-time-control checkbox propagates player 1's time control to player 2 when re-enabled", () => {
  const { container, jotai } = mount();

  act(() => {
    jotai.set(gamePlayer1SettingsAtom, {
      type: "human",
      name: "A",
      timeControl: { milliseconds: ms(300_000), increment: ms(5_000) },
      timeUnit: "m",
      incrementUnit: "s",
    });
    jotai.set(gamePlayer2SettingsAtom, {
      type: "human",
      name: "B",
      timeControl: { milliseconds: ms(180_000), increment: ms(2_000) },
      timeUnit: "m",
      incrementUnit: "s",
    });
  });

  const checkbox = checkboxByLabel(container, "SameTimeControl");
  // default atom is true: uncheck (no propagation), then re-check (propagates)
  click(checkbox);
  expect(jotai.get(gameSameTimeControlAtom)).toBe(false);
  expect(jotai.get(gamePlayer2SettingsAtom).timeControl).toEqual({
    milliseconds: 180_000,
    increment: 2_000,
  });

  click(checkbox);
  expect(jotai.get(gameSameTimeControlAtom)).toBe(true);
  expect(jotai.get(gamePlayer2SettingsAtom).timeControl).toEqual({
    milliseconds: 300_000,
    increment: 5_000,
  });
});

test("opening book: checkbox reveals the file input and the bin max-ply number input", () => {
  const { container, jotai } = mount();

  act(() => {
    jotai.set(gameOpeningBookPathAtom, "/books/main.bin");
  });

  const checkbox = checkboxByLabel(container, "EnableOpeningBook");
  expect(checkbox.checked).toBe(false);
  click(checkbox);

  expect(jotai.get(gameOpeningBookEnabledAtom)).toBe(true);
  // bin path -> Polyglot max plies input appears
  expect(inputByLabel(container, "Polyglot max plies", "number")).toBeTruthy();
});

test("non-bin opening book path hides the max-ply input", () => {
  const { container, jotai } = mount();

  act(() => {
    jotai.set(gameOpeningBookEnabledAtom, true);
    jotai.set(gameOpeningBookPathAtom, "/books/main.pgn");
  });

  expect(text(container)).not.toContain("Polyglot");
});

test("selecting an opening book stores the chosen path", async () => {
  const { container, jotai } = mount();

  act(() => {
    jotai.set(gameOpeningBookEnabledAtom, true);
  });
  // FileInput renders an Input component="button" carrying mantine input classes
  const fileButton = container.querySelector<HTMLButtonElement>("button.mantine-Input-input");
  if (!fileButton) throw new Error("file input button not found");

  await act(async () => {
    fileButton.click();
  });

  expect(openMock).toHaveBeenCalled();
  expect(jotai.get(gameOpeningBookPathAtom)).toBe("/books/main.pgn");
});

test("a cancelled book selection leaves the path unchanged", async () => {
  openMock.mockResolvedValue(null);
  const { container, jotai } = mount();

  act(() => {
    jotai.set(gameOpeningBookEnabledAtom, true);
    jotai.set(gameOpeningBookPathAtom, "/books/keep.pgn");
  });

  const fileButton = container.querySelector<HTMLButtonElement>("button.mantine-Input-input");
  if (!fileButton) throw new Error("file input button not found");

  await act(async () => {
    fileButton.click();
  });

  expect(jotai.get(gameOpeningBookPathAtom)).toBe("/books/keep.pgn");
});

test("max-ply input clamps values to at least 1 and truncates fractions", () => {
  const { container, jotai } = mount();

  act(() => {
    jotai.set(gameOpeningBookEnabledAtom, true);
    jotai.set(gameOpeningBookPathAtom, "/books/main.bin");
    jotai.set(gameOpeningBookMaxPlyAtom, 40);
  });

  const numberInput = inputByLabel(container, "Polyglot max plies", "number");

  setInputValue(numberInput, "0");
  expect(jotai.get(gameOpeningBookMaxPlyAtom)).toBe(1);

  setInputValue(numberInput, "12.7");
  expect(jotai.get(gameOpeningBookMaxPlyAtom)).toBe(12);
});

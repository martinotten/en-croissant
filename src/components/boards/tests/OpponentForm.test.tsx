import { MantineProvider } from "@mantine/core";
import { useState } from "react";
import { beforeEach, expect, test, vi } from "vitest";
import { OpponentForm } from "@/components/boards/OpponentForm";
import { DEFAULT_TIME_CONTROL, type OpponentSettings } from "@/state/atoms/game";
import { act, click, render, setInputValue } from "@/tests/harness";

// Children with heavy or IO-bound internals are stubbed; OpponentForm's own
// wiring is what is under test.
vi.mock("@/components/boards/EnginesSelect", () => ({
  EnginesSelect: ({ setEngine }: { engine: unknown; setEngine: (e: unknown) => void }) => (
    <button
      data-testid="engines-select"
      onClick={() =>
        setEngine({
          type: "local",
          id: "e1",
          name: "Engine 1",
          version: "1",
          path: "/x",
          settings: [{ name: "MultiPV", value: 3 }],
        })
      }
    >
      engines
    </button>
  ),
}));
vi.mock("@/components/panels/analysis/EngineSettingsForm", () => ({
  default: () => <div data-testid="settings-form" />,
}));
vi.mock("@/components/common/GoModeInput", () => ({
  default: ({ setGoMode }: { setGoMode: (go: { t: "Depth"; c: number }) => void }) => (
    <button data-testid="go-mode-input" onClick={() => setGoMode({ t: "Depth", c: 30 })}>
      go-mode
    </button>
  ),
}));
const timeInputCalls = vi.hoisted(() => ({
  secondsSetValue: null as null | ((v: { t: string; c: number }) => void),
  incrementSetValue: null as null | ((v: { t: string; c: number }) => void),
  secondsTypeChange: null as null | ((t: string) => void),
  incrementTypeChange: null as null | ((t: string) => void),
}));
vi.mock("@/components/common/TimeInput", () => ({
  default: ({
    defaultType,
    setValue,
    onTypeChange,
  }: {
    defaultType?: string;
    value: number;
    setValue: (v: { t: string; c: number }) => void;
    onTypeChange?: (t: string) => void;
  }) => (
    <button
      data-testid={defaultType === "m" ? "time-input" : "increment-input"}
      onClick={() => {
        if (defaultType === "m") {
          timeInputCalls.secondsSetValue = setValue;
          timeInputCalls.secondsTypeChange = onTypeChange ?? null;
        } else {
          timeInputCalls.incrementSetValue = setValue;
          timeInputCalls.incrementTypeChange = onTypeChange ?? null;
        }
        setValue({ t: "Time", c: 42_000 });
      }}
    >
      time
    </button>
  ),
}));

function humanOpponent(): OpponentSettings {
  return {
    type: "human",
    name: "Alice",
    timeControl: DEFAULT_TIME_CONTROL,
    timeUnit: "m",
    incrementUnit: "s",
  };
}

function engineOpponent(): OpponentSettings {
  return {
    type: "engine",
    engine: null,
    go: { t: "Depth", c: 24 },
    timeControl: DEFAULT_TIME_CONTROL,
    timeUnit: "m",
    incrementUnit: "s",
  };
}

function mount(options: { opponent?: OpponentSettings; sameTimeControl?: boolean } = {}) {
  function Harness() {
    const [opponent, setOpponent] = useState<OpponentSettings>(options.opponent ?? humanOpponent());
    const [other, setOther] = useState<OpponentSettings>(humanOpponent());
    return (
      <>
        <OpponentForm
          sameTimeControl={options.sameTimeControl ?? false}
          opponent={opponent}
          setOpponent={setOpponent}
          setOtherOpponent={setOther}
        />
        <output data-testid="opponent">{JSON.stringify(opponent)}</output>
        <output data-testid="other">{JSON.stringify(other)}</output>
      </>
    );
  }
  const rendered = render(
    <MantineProvider>
      <Harness />
    </MantineProvider>,
  );
  return rendered;
}

function state(container: HTMLElement, testid: string): any {
  const node = container.querySelector(`[data-testid="${testid}"]`);
  if (!node) throw new Error(`missing ${testid}`);
  return JSON.parse(node.textContent ?? "null");
}

function segmentedButton(container: HTMLElement, key: string): HTMLElement {
  const label = Array.from(container.querySelectorAll("label")).find(
    (l) => l.textContent?.trim() === key,
  );
  if (!label) throw new Error(`segmented label "${key}" not found`);
  return label;
}

beforeEach(() => {
  timeInputCalls.secondsSetValue = null;
  timeInputCalls.incrementSetValue = null;
  timeInputCalls.secondsTypeChange = null;
  timeInputCalls.incrementTypeChange = null;
});

test("switches human to engine, clearing the engine and keeping the default go mode", () => {
  const { container } = mount();

  click(segmentedButton(container, "Common.Engine"));

  const opponent = state(container, "opponent");
  expect(opponent.type).toBe("engine");
  expect(opponent.engine).toBeNull();
  expect(opponent.go).toEqual({ t: "Depth", c: 24 });
});

test("switches engine back to human, naming the player and hiding the engine section", () => {
  const { container } = mount({ opponent: engineOpponent() });

  click(segmentedButton(container, "Board.Opponent.Human"));

  const opponent = state(container, "opponent");
  expect(opponent).toMatchObject({ type: "human", name: "Player" });
  expect(container.querySelector('[data-testid="engines-select"]')).toBeNull();
  expect(container.querySelector('[data-testid="settings-form"]')).toBeNull();
});

test("edits the human player name", () => {
  const { container } = mount();

  const input = container.querySelector("input.mantine-Input-input") as HTMLInputElement;
  setInputValue(input, "Bob");

  expect(state(container, "opponent").name).toBe("Bob");
});

test("selecting an engine wires the engine and its settings into the opponent", () => {
  const { container } = mount({ opponent: engineOpponent() });

  click(container.querySelector('[data-testid="engines-select"]') as HTMLElement);

  const opponent = state(container, "opponent");
  expect(opponent.engine?.id).toBe("e1");
  expect(opponent.engineSettings).toEqual([{ name: "MultiPV", value: 3 }]);
  expect(container.querySelector('[data-testid="settings-form"]')).not.toBeNull();
});

test("switching to unlimited propagates the cleared time control to the other opponent when sameTimeControl is on", () => {
  const { container } = mount({ sameTimeControl: true });

  click(segmentedButton(container, "Board.Opponent.Unlimited"));

  expect(state(container, "opponent").timeControl).toBeUndefined();
  expect(state(container, "other").timeControl).toBeUndefined();
});

test("switching to unlimited does not touch the other opponent when sameTimeControl is off", () => {
  const { container } = mount({ sameTimeControl: false });

  click(segmentedButton(container, "Board.Opponent.Unlimited"));

  expect(state(container, "opponent").timeControl).toBeUndefined();
  expect(state(container, "other").timeControl).toEqual(DEFAULT_TIME_CONTROL);
});

test("switching back to time restores the default time control", () => {
  const { container } = mount();

  click(segmentedButton(container, "Board.Opponent.Unlimited"));
  click(segmentedButton(container, "GoMode.Time"));

  expect(state(container, "opponent").timeControl).toEqual(DEFAULT_TIME_CONTROL);
});

test("seconds input wires the value back and preserves the increment", () => {
  const { container } = mount();

  click(container.querySelector('[data-testid="time-input"]') as HTMLElement);

  const opponent = state(container, "opponent");
  expect(opponent.timeControl).toEqual({
    milliseconds: 42_000,
    increment: DEFAULT_TIME_CONTROL.increment,
  });
});

test("increment input wires the value back and preserves the seconds", () => {
  const { container } = mount();

  click(container.querySelector('[data-testid="increment-input"]') as HTMLElement);

  const opponent = state(container, "opponent");
  expect(opponent.timeControl).toEqual({
    milliseconds: DEFAULT_TIME_CONTROL.milliseconds,
    increment: 42_000,
  });
});

test("seconds changes propagate to the other opponent when sameTimeControl is on", () => {
  const { container } = mount({ sameTimeControl: true });

  click(container.querySelector('[data-testid="time-input"]') as HTMLElement);

  expect(state(container, "other").timeControl).toEqual({
    milliseconds: 42_000,
    increment: DEFAULT_TIME_CONTROL.increment,
  });
});

test("time-unit changes propagate to the other opponent when sameTimeControl is on", () => {
  const { container } = mount({ sameTimeControl: true });

  click(container.querySelector('[data-testid="time-input"]') as HTMLElement);
  expect(timeInputCalls.secondsTypeChange).not.toBeNull();
  act(() => timeInputCalls.secondsTypeChange?.("s"));

  expect(state(container, "opponent").timeUnit).toBe("s");
  expect(state(container, "other").timeUnit).toBe("s");
});

test("engine with time control hides the go-mode input; unlimited reveals it", () => {
  const { container } = mount({ opponent: engineOpponent() });

  expect(container.querySelector('[data-testid="go-mode-input"]')).toBeNull();

  click(segmentedButton(container, "Board.Opponent.Unlimited"));

  expect(container.querySelector('[data-testid="go-mode-input"]')).not.toBeNull();
});

test("go-mode changes wire back into the engine opponent", () => {
  const { container } = mount({
    opponent: { ...engineOpponent(), timeControl: undefined },
  });

  click(container.querySelector('[data-testid="go-mode-input"]') as HTMLElement);

  expect(state(container, "opponent").go).toEqual({ t: "Depth", c: 30 });
});

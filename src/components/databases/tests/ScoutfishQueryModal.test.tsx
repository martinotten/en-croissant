import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ScoutfishQueryModal } from "../ScoutfishQueryModal";
import type { ScoutfishCondition } from "../scoutfishQuery";
import { buildScoutfishJson } from "../scoutfishQuery";
import { act, click, flush, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  pass: 0,
  cards: [] as {
    pass: number;
    condition: ScoutfishCondition;
    index?: number;
    onChange: (updated: ScoutfishCondition) => void;
    onRemove?: () => void;
  }[],
  dragEnds: [] as ((result: {
    source: { index: number };
    destination: { index: number } | null;
  }) => void)[],
}));

vi.mock("../ConditionCard", () => ({
  ConditionCard: (props: {
    condition: ScoutfishCondition;
    index?: number;
    onChange: (updated: ScoutfishCondition) => void;
    onRemove?: () => void;
  }) => {
    mocks.cards.push({ ...props, pass: mocks.pass });
    return <div data-testid="condition-card">{props.condition.id}</div>;
  },
}));
// `buildScoutfishJson` runs once per modal render, which marks the pass the
// condition cards below belong to
vi.mock("../scoutfishQuery", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../scoutfishQuery")>();
  return {
    ...actual,
    buildScoutfishJson: (state: Parameters<typeof actual.buildScoutfishJson>[0]) => {
      mocks.pass += 1;
      return actual.buildScoutfishJson(state);
    },
  };
});
vi.mock("@hello-pangea/dnd", () => ({
  DragDropContext: ({
    children,
    onDragEnd,
  }: {
    children: React.ReactNode;
    onDragEnd: (typeof mocks.dragEnds)[number];
  }) => {
    mocks.dragEnds.push(onDragEnd);
    return <div data-testid="dnd">{children}</div>;
  },
  Droppable: ({
    children,
  }: {
    children: (provided: Record<string, unknown>) => React.ReactNode;
  }) => <div>{children({ innerRef: () => {}, droppableProps: {}, placeholder: null })}</div>,
  Draggable: ({
    children,
    draggableId,
    index,
    isDragDisabled,
  }: {
    children: (provided: Record<string, unknown>) => React.ReactNode;
    draggableId: string;
    index: number;
    isDragDisabled: boolean;
  }) => (
    <div
      data-testid="draggable"
      data-id={draggableId}
      data-index={index}
      data-disabled={String(isDragDisabled)}
    >
      {children({ innerRef: () => {}, draggableProps: {}, dragHandleProps: {} })}
    </div>
  ),
}));

function renderModal(overrides: { onApply?: (json: string) => void } = {}) {
  const onApply = overrides.onApply ?? vi.fn<(json: string) => void>();
  const onClose = vi.fn<() => void>();
  const view = render(
    <MantineProvider>
      <ScoutfishQueryModal opened onClose={onClose} onApply={onApply} />
    </MantineProvider>,
  );
  return { ...view, onApply, onClose };
}

function button(label: string) {
  const element = [...document.body.querySelectorAll("button")].find((candidate) =>
    (candidate.textContent ?? "").includes(label),
  );
  if (!element) throw new Error(`no button labelled ${label}`);
  return element as HTMLButtonElement;
}

/** Mantine's segmented control puts its radio beside the label, not inside it. */
function mode(value: string) {
  const input = document.body.querySelector(`input[value="${value}"]`) as HTMLInputElement | null;
  if (!input) throw new Error(`no mode ${value}`);
  return input;
}

/** The cards of the newest render only. */
function cards() {
  const pass = Math.max(...mocks.cards.map((card) => card.pass));
  return mocks.cards.filter((card) => card.pass === pass);
}

/** A state update from a captured callback has to run inside `act`. */
function edit(condition: Parameters<ReturnType<typeof cards>[number]["onChange"]>[0]) {
  act(() => cards().at(-1)!.onChange(condition));
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  mocks.cards.length = 0;
  mocks.dragEnds.length = 0;
  mocks.pass = 0;
});

describe("ScoutfishQueryModal", () => {
  it("opens on the simple mode with one empty condition", () => {
    renderModal();

    expect(text(document.body)).toContain("Advanced Search");
    expect(text(document.body)).toContain("All rules must match the same position.");
    expect(cards()).toHaveLength(1);
    expect(cards()[0].index).toBeUndefined();
    // a plain condition offers no drag handle and no removal
    expect(cards()[0].onRemove).toBeUndefined();
    expect(document.body.querySelector('[data-testid="dnd"]')).toBeNull();
    expect(text(document.body)).not.toContain("Add Step");
  });

  it("applies the built query and closes", () => {
    const { onApply, onClose } = renderModal();

    edit({ id: "c", rules: [{ type: "pass", values: [] }] });
    click(button("Apply Search"));

    expect(onApply).toHaveBeenCalledWith(JSON.stringify({ pass: "" }));
    expect(onClose).toHaveBeenCalled();
  });

  it("closes without applying", () => {
    const { onApply, onClose } = renderModal();

    click(button("Cancel"));

    expect(onApply).not.toHaveBeenCalled();
    expect(onClose).toHaveBeenCalled();
  });

  it("disables applying an empty or duplicated query", () => {
    renderModal();

    expect(button("Apply Search").disabled).toBe(true);

    edit({
      id: "c",
      rules: [
        { type: "material", values: [] },
        { type: "material", values: [] },
      ],
    });
    expect(button("Apply Search").disabled).toBe(true);
    expect(text(document.body)).toContain("Each rule type can appear only once in Simple mode.");
  });

  it("clears the query back to its default", () => {
    renderModal();

    edit({ id: "c", rules: [{ type: "pass", values: [] }] });
    click(button("Clear All"));

    // a fresh condition replaces the edited one
    expect(cards().at(-1)!.condition.id).not.toBe("c");
    expect(button("Apply Search").disabled).toBe(true);
  });

  it("previews the query as valid, duplicated or empty", () => {
    const { onApply } = renderModal();
    void onApply;
    click(button("Show Query"));
    expect(text(document.body)).toContain("Query Preview");
    expect(text(document.body)).toContain("Empty");
    expect(text(document.body)).toContain("// Empty query — add rules above");
    // the toggle now offers to hide it again
    expect(button("Hide Query")).toBeDefined();

    edit({
      id: "c",
      rules: [
        { type: "material", values: [] },
        { type: "material", values: [] },
      ],
    });
    expect(text(document.body)).toContain("Duplicates");
    expect(text(document.body)).toContain("// Resolve duplicate rule types above");

    edit({ id: "c", rules: [{ type: "material", values: ["KQ vs K"] }] });
    expect(text(document.body)).toContain("Valid");
    expect(text(document.body)).toContain('"material": "KQ vs K"');
  });

  it("hides the preview again", () => {
    renderModal();

    click(button("Show Query"));
    expect(text(document.body)).toContain("Query Preview");

    click(button("Hide Query"));
    expect(text(document.body)).not.toContain("Query Preview");
  });
});

describe("ScoutfishQueryModal ordered modes", () => {
  async function switchMode(value: string) {
    click(mode(value));
    await flush();
  }

  it("explains the sequence mode and turns the condition into a step", async () => {
    renderModal();

    await switchMode("Sequence");

    expect(text(document.body)).toContain(
      "Each step must match in order, but can occur at any later point in the game.",
    );
    expect(document.body.querySelector('[data-testid="dnd"]')).not.toBeNull();
    expect(text(document.body)).toContain("Add Step");
    expect(cards().at(-1)!.index).toBe(0);
    expect(cards().at(-1)!.onRemove).toBeUndefined();
  });

  it("explains the streak mode", async () => {
    renderModal();

    await switchMode("Streak");

    expect(text(document.body)).toContain("Each step must match on consecutive half-moves.");
  });

  it("adds a step, removes it again and offers no removal for a single step", async () => {
    renderModal();
    await switchMode("Sequence");

    click(button("Add Step"));
    await flush();

    expect(cards()).toHaveLength(2);
    expect(cards()[0].index).toBe(0);
    expect(cards()[1].index).toBe(1);
    // with two steps both can be removed
    expect(cards()[0].onRemove).toBeInstanceOf(Function);
    expect(cards()[1].onRemove).toBeInstanceOf(Function);

    act(() => cards()[0].onRemove!());
    await flush();

    expect(cards()).toHaveLength(1);
    expect(cards()[0].index).toBe(0);
    expect(cards()[0].onRemove).toBeUndefined();
  });

  it("edits the step that was reported", async () => {
    renderModal();
    await switchMode("Sequence");
    click(button("Add Step"));
    await flush();

    act(() => cards()[1].onChange({ id: "edited", rules: [{ type: "pass", values: [] }] }));
    await flush();

    expect(text(document.body)).toContain("edited");
    expect(cards().at(-1)!.index).toBe(1);
  });

  it("keeps the ordered steps and says so while a duplicate remains", async () => {
    renderModal();
    await switchMode("Sequence");

    edit({
      id: "dup",
      rules: [
        { type: "material", values: [] },
        { type: "material", values: [] },
      ],
    });
    await flush();

    expect(text(document.body)).toContain("Each rule type can appear only once per step.");
    expect(button("Apply Search").disabled).toBe(true);

    await switchMode("Simple");
    expect(text(document.body)).toContain("All rules must match the same position.");
    // the flattened simple mode keeps the duplicate visible
    expect(button("Apply Search").disabled).toBe(true);
  });

  it("reorders the steps on drop", async () => {
    renderModal();
    await switchMode("Sequence");
    click(button("Add Step"));
    await flush();

    const before = cards().map((card) => card.condition.id);
    mocks.dragEnds[0]({ source: { index: 0 }, destination: { index: 1 } });
    await flush();

    const after = cards().map((card) => card.condition.id);
    expect(after).toEqual([before[1], before[0]]);
    expect(cards()[0].index).toBe(0);
    expect(cards()[1].index).toBe(1);
  });

  it("ignores a drop outside the list or onto the same step", async () => {
    renderModal();
    await switchMode("Sequence");
    click(button("Add Step"));
    await flush();

    const before = cards().map((card) => card.condition.id);

    mocks.dragEnds[0]({ source: { index: 0 }, destination: null });
    await flush();
    expect(cards().map((card) => card.condition.id)).toEqual(before);

    mocks.dragEnds[0]({ source: { index: 1 }, destination: { index: 1 } });
    await flush();
    expect(cards().map((card) => card.condition.id)).toEqual(before);
  });

  it("disables dragging a single step", async () => {
    renderModal();
    await switchMode("Sequence");

    expect(
      document.body.querySelector('[data-testid="draggable"]')?.getAttribute("data-disabled"),
    ).toBe("true");

    click(button("Add Step"));
    await flush();

    expect(
      [...document.body.querySelectorAll('[data-testid="draggable"]')].every(
        (item) => item.getAttribute("data-disabled") === "false",
      ),
    ).toBe(true);
  });

  it("applies the ordered query as a sequence", async () => {
    const { onApply } = renderModal();
    await switchMode("Sequence");

    edit({ id: "a", rules: [{ type: "pass", values: [] }] });
    await flush();
    click(button("Apply Search"));

    expect(onApply).toHaveBeenCalledWith(
      JSON.stringify(
        buildScoutfishJson({
          mode: "sequence",
          conditions: [{ id: "a", rules: [{ type: "pass", values: [] }] }],
        }),
      ),
    );
  });
});

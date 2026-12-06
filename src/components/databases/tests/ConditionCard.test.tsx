import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ConditionCard } from "../ConditionCard";
import type { ConditionRule, ScoutfishCondition } from "../scoutfishQuery";
import { act, click, render, setInputValue, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  pieceCount: [] as { type: string; value: string; onChange: (value: string) => void }[],
  pieceToggle: [] as { value: string; excludeKing: boolean; onChange: (value: string) => void }[],
  subFen: [] as { value: string; onChange: (fen: string) => void }[],
}));

vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock("../PieceInput", () => ({
  PieceCountEditor: (props: { type: string; value: string; onChange: (v: string) => void }) => {
    mocks.pieceCount.push(props);
    return (
      <div
        data-testid="piece-count"
        data-type={props.type}
        data-value={props.value}
        onClick={() => props.onChange("KBP vs K")}
      />
    );
  },
  PieceToggleBar: (props: {
    value: string;
    excludeKing: boolean;
    onChange: (v: string) => void;
  }) => {
    mocks.pieceToggle.push(props);
    return (
      <div
        data-testid="piece-toggle"
        data-exclude-king={String(props.excludeKing)}
        data-value={props.value}
        onClick={() => props.onChange("knight")}
      />
    );
  },
}));
vi.mock("../SubFenEditor", () => ({
  SubFenEditor: (props: { value: string; onChange: (fen: string) => void }) => {
    mocks.subFen.push(props);
    return <div data-testid="sub-fen" onClick={() => props.onChange("new-fen w - - 0 1")} />;
  },
}));

const rule = (type: ConditionRule["type"], values: string[] = []): ConditionRule => ({
  type,
  values,
});

const material = rule("material", ["KQ vs K"]);
const stm = rule("stm", ["white"]);

function condition(rules: ConditionRule[]): ScoutfishCondition {
  return { id: "c1", rules };
}

function renderCard(
  value: ScoutfishCondition,
  overrides: {
    index?: number;
    dragHandleProps?: Record<string, unknown> | null;
    onRemove?: () => void;
  } = {},
) {
  const onChange = vi.fn<(updated: ScoutfishCondition) => void>();
  const view = render(
    <MantineProvider>
      <ConditionCard
        condition={value}
        index={overrides.index}
        dragHandleProps={overrides.dragHandleProps as never}
        onChange={onChange}
        onRemove={overrides.onRemove}
      />
    </MantineProvider>,
  );
  return { ...view, onChange };
}

/** Mantine keeps every closed dropdown mounted; only the open one answers. */
function dropdownOf(input: HTMLInputElement) {
  const listId = input.getAttribute("aria-controls");
  return [...document.body.querySelectorAll(`[id="${listId}"] [role="option"]`)];
}

/** Mantine keeps a collapsed `Collapse` mounted and hides it with an inline style. */
function isVisible(element: Element) {
  for (let node: Element | null = element; node; node = node.parentElement) {
    if ((node.getAttribute("style") ?? "").includes("display: none")) return false;
  }
  return true;
}

function option(label: string) {
  const element = [...document.body.querySelectorAll('[role="option"]')].find((candidate) =>
    (candidate.textContent ?? "").includes(label),
  );
  if (!element) throw new Error(`no option ${label}`);
  return element;
}

/** Mantine ignores an input change unless the field is focused. */
function type(input: HTMLInputElement, value: string) {
  act(() => input.focus());
  setInputValue(input, value);
}

function submit(input: HTMLInputElement) {
  act(() =>
    input.dispatchEvent(
      new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }),
    ),
  );
}

async function settle(ms = 60) {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, ms));
  });
}

function ruleRow(index = 0): HTMLElement {
  const rows = [...document.body.querySelectorAll<HTMLElement>('[class*="ruleRow"]')];
  if (!rows[index]) throw new Error(`no rule row ${index} of ${rows.length}`);
  return rows[index];
}

function typeSelect(index = 0) {
  const select = ruleRow(index).querySelector('[class*="ruleType"] input');
  if (!select) throw new Error(`no type select ${index}`);
  return select as HTMLInputElement;
}

function tagsInput(index = 0) {
  const input = ruleRow(index).querySelector('[class*="TagsInput"] input');
  if (!input) throw new Error(`no tags input ${index}`);
  return input as HTMLInputElement;
}

function findAddRuleButton() {
  return ([...document.body.querySelectorAll("button")].find((candidate) =>
    (candidate.textContent ?? "").includes("Add rule"),
  ) ?? null) as HTMLButtonElement | null;
}

function addRuleButton() {
  const button = findAddRuleButton();
  if (!button) throw new Error("no add rule button");
  return button;
}

const EVERY_TYPE = [
  rule("material"),
  rule("imbalance"),
  rule("sub-fen"),
  rule("white-move"),
  rule("black-move"),
  rule("moved"),
  rule("captured"),
  rule("stm"),
  rule("pass"),
];

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  mocks.pieceCount.length = 0;
  mocks.pieceToggle.length = 0;
  mocks.subFen.length = 0;
});

describe("ConditionCard heading", () => {
  it("counts the rules in the singular and the plural", () => {
    renderCard(condition([material]));
    expect(text(document.body)).toContain("1 rule");

    renderCard(condition([material, stm]));
    expect(text(document.body)).toContain("2 rules");
  });

  it("hides the step badge and the collapse of a plain condition", () => {
    renderCard(condition([material]));

    expect(text(document.body)).not.toContain("Step ");
    expect(document.body.querySelector("button[aria-expanded]")).toBeNull();
  });

  it("numbers a step and offers its drag handle", () => {
    renderCard(condition([material]), {
      index: 2,
      dragHandleProps: { "data-grip": "handle" },
    });

    expect(text(document.body)).toContain("Step 3");
    expect(document.body.querySelector("[data-grip]")).not.toBeNull();
  });

  it("removes the whole condition on request", () => {
    const onRemove = vi.fn<() => void>();
    renderCard(condition([material]), { onRemove });

    const icons = [...document.body.querySelectorAll("button.mantine-ActionIcon-root")];
    expect(icons).toHaveLength(1);
    click(icons[0]);

    expect(onRemove).toHaveBeenCalled();
  });
});

describe("ConditionCard collapsing", () => {
  it("summarises the rules while a step is collapsed", async () => {
    renderCard(condition([material, stm, rule("captured")]), { index: 0 });

    const toggle = document.body.querySelector("button[aria-expanded]") as Element;
    expect(toggle.getAttribute("aria-expanded")).toBe("true");

    click(toggle);
    await settle();

    expect(text(document.body)).toContain(
      "Material: KQ vs K · Side to Move: white · Captured Piece(s): Quiet move",
    );
    expect(text(document.body)).not.toContain("3 rules");
    expect(isVisible(ruleRow())).toBe(false);
    expect(findAddRuleButton()).toBeNull();
  });

  it("expands again and counts a single rule", async () => {
    renderCard(condition([material]), { index: 1 });

    const toggle = document.body.querySelector("button[aria-expanded]") as Element;
    click(toggle);
    await settle();
    expect(text(document.body)).toContain("Material: KQ vs K");

    click(toggle);
    await settle();
    expect(text(document.body)).toContain("1 rule");
  });

  it("leaves a plain condition expanded", () => {
    renderCard(condition([material, stm]));

    expect(text(document.body)).toContain("2 rules");
    expect(isVisible(ruleRow())).toBe(true);
  });
});

describe("ConditionCard rules", () => {
  it("adds the first rule type that is still free", () => {
    const { onChange } = renderCard(condition([material]));

    click(addRuleButton());

    expect(onChange).toHaveBeenCalledWith(
      expect.objectContaining({
        id: "c1",
        rules: [material, { type: "imbalance", values: [] }],
      }),
    );
  });

  it("disables adding once every rule type is used", () => {
    renderCard(condition(EVERY_TYPE));

    expect(addRuleButton().disabled).toBe(true);
  });

  it("drops the rule that was removed", () => {
    const { onChange } = renderCard(condition([material, stm]));

    click(ruleRow(1).querySelector('[class*="ruleRemove"] button') as Element);

    expect(onChange).toHaveBeenCalledWith({ id: "c1", rules: [material] });
  });

  it("replaces only the rule that was edited", () => {
    const { onChange } = renderCard(condition([material, stm]));

    click(document.body.querySelectorAll('[data-testid="piece-count"]')[0]);

    expect(onChange).toHaveBeenCalledWith({
      id: "c1",
      rules: [rule("material", ["KBP vs K"]), stm],
    });
  });

  it("offers no rule removal while a single rule is left", () => {
    renderCard(condition([material]));

    expect(ruleRow().querySelector('[class*="ruleRemove"] button')).toBeNull();
  });

  it("disables the rule types another rule already uses", async () => {
    renderCard(condition([rule("material"), rule("stm", ["white"])]));

    click(typeSelect(0));
    await settle();

    const options = dropdownOf(typeSelect(0));
    expect(options).toHaveLength(9);
    expect(
      options
        .filter((item) => item.getAttribute("aria-disabled") === "true")
        .map((item) => item.textContent),
    ).toEqual(["Side to Move"]);
  });

  it("flags a condition whose two rules share a type", () => {
    renderCard(condition([rule("material"), rule("material", ["KBP vs K"])]));

    const selects = [...document.body.querySelectorAll('[class*="ruleType"]')];
    expect(selects.filter((select) => select.hasAttribute("data-error"))).toHaveLength(2);
  });

  it("resets the values when the rule type changes", async () => {
    const { onChange } = renderCard(condition([rule("material", ["KQ vs K"])]));

    click(typeSelect(0));
    await settle();
    click(option("Side to Move"));

    expect(onChange).toHaveBeenCalledWith({ id: "c1", rules: [{ type: "stm", values: [] }] });
  });
});

describe("ConditionCard rule editors", () => {
  it("says a pass rule matches any position", () => {
    renderCard(condition([rule("pass")]));

    expect(text(ruleRow())).toContain("Matches any position");
    expect(document.body.querySelector('[data-testid="piece-count"]')).toBeNull();
  });

  it("marks the count rules and hands their editor the stored value", () => {
    renderCard(condition([rule("material", ["KQ vs K"]), rule("imbalance")]));

    expect(mocks.pieceCount.map((edit) => [edit.type, edit.value])).toEqual([
      ["material", "KQ vs K"],
      ["imbalance", ""],
    ]);
    expect(ruleRow(0).getAttribute("data-count-rule")).toBe("true");
    expect(ruleRow(1).getAttribute("data-count-rule")).toBe("true");
  });

  it("drops the count when the piece editor is cleared", () => {
    const { onChange } = renderCard(condition([rule("material", ["KQ vs K"])]));

    mocks.pieceCount[0].onChange("");

    expect(onChange).toHaveBeenCalledWith({
      id: "c1",
      rules: [{ type: "material", values: [] }],
    });
  });

  it("toggles a moved or captured piece and excludes the king when capturing", () => {
    renderCard(condition([rule("moved"), rule("captured", ["knight"])]));

    expect(mocks.pieceToggle.map((toggle) => [toggle.value, toggle.excludeKing])).toEqual([
      ["", false],
      ["knight", true],
    ]);

    mocks.pieceToggle[0].onChange("knight");
    expect(mocks.pieceToggle[0].onChange).toBeInstanceOf(Function);
  });

  it("opens the sub-fen board and replaces only its first pattern", async () => {
    const { onChange } = renderCard(condition([rule("sub-fen", ["first", "second"])]));

    expect(tagsInput().getAttribute("placeholder")).toBe("Type a sub-FEN pattern and press Enter");
    expect(isVisible(document.body.querySelector('[data-testid="sub-fen"]')!)).toBe(false);

    const toggle = [...document.body.querySelectorAll("button")].find((candidate) =>
      (candidate.textContent ?? "").includes("Edit board"),
    ) as HTMLButtonElement;
    click(toggle);
    await settle();

    expect(toggle.textContent).toContain("Hide board");
    expect(mocks.subFen.at(-1)!.value).toBe("first");
    expect(isVisible(document.body.querySelector('[data-testid="sub-fen"]')!)).toBe(true);

    click(document.body.querySelector('[data-testid="sub-fen"]') as Element);

    expect(onChange).toHaveBeenCalledWith({
      id: "c1",
      rules: [{ type: "sub-fen", values: ["new-fen w - - 0 1", "second"] }],
    });
  });

  it("adds a sub-fen pattern through the tags input", () => {
    const { onChange } = renderCard(condition([rule("sub-fen")]));

    type(tagsInput(), "8/8/8/8/8/8/8/8");
    submit(tagsInput());

    expect(onChange).toHaveBeenCalledWith({
      id: "c1",
      rules: [{ type: "sub-fen", values: ["8/8/8/8/8/8/8/8"] }],
    });
  });

  it("edits the white and the black move lists with their own hint", () => {
    const { onChange } = renderCard(condition([rule("white-move", ["e8=Q"]), rule("black-move")]));

    expect(tagsInput(0).getAttribute("placeholder")).toBe("e.g. e8=Q, O-O — press Enter to add");
    expect(tagsInput(1).getAttribute("placeholder")).toBe("e.g. O-O-O, Rac1 — press Enter to add");

    type(tagsInput(1), "Rac1");
    submit(tagsInput(1));

    expect(onChange).toHaveBeenCalledWith({
      id: "c1",
      rules: [rule("white-move", ["e8=Q"]), rule("black-move", ["Rac1"])],
    });
  });

  it("picks the side to move and can clear it", async () => {
    const { onChange } = renderCard(condition([rule("stm")]));

    const select = ruleRow().querySelector('[class*="ruleValue"] input') as HTMLInputElement;
    click(select);
    await settle();
    click(dropdownOf(select).find((item) => (item.textContent ?? "").includes("Black")) as Element);

    expect(onChange).toHaveBeenCalledWith({
      id: "c1",
      rules: [{ type: "stm", values: ["black"] }],
    });
  });

  it("clears the side to move", async () => {
    const { onChange } = renderCard(condition([rule("stm", ["black"])]));

    const clear = ruleRow().querySelector(
      '[class*="ruleValue"] [class*="Input-clearSection"], [class*="ruleValue"] button',
    );
    expect(clear).not.toBeNull();
    click(clear as Element);
    await settle();

    expect(onChange).toHaveBeenCalledWith({ id: "c1", rules: [{ type: "stm", values: [] }] });
  });
});

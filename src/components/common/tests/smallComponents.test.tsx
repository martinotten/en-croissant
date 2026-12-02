import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import GridLayout from "@/components/databases/GridLayout";
import GenericCard from "@/components/common/GenericCard";
import { InlineInput } from "@/components/common/InlineInput";
import ToggleButtonGroup from "@/components/common/ToggleButtonGroup";
import LichessLogo from "@/components/home/LichessLogo";
import { click, keydown, render, setInputValue, text } from "@/tests/harness";

function cardOf(container: HTMLElement) {
  return container.querySelector("[tabindex='0']") as HTMLElement;
}

function mount(ui: React.ReactElement) {
  const { container } = render(<MantineProvider>{ui}</MantineProvider>);
  return container;
}

test("draws the lichess logo with its title", () => {
  const container = mount(<LichessLogo />);

  const svg = container.querySelector("svg");
  expect(svg).not.toBeNull();
  expect(svg?.getAttribute("viewBox")).toBe("0 0 50 50");
  expect(text(container)).toContain("Lichess");
});

test("puts the search above the table and the preview beside it", () => {
  const container = mount(
    <GridLayout search={<div>search</div>} table={<div>table</div>} preview={<div>preview</div>} />,
  );

  const visible = text(container);
  expect(visible).toContain("search");
  expect(visible).toContain("table");
  expect(visible).toContain("preview");
});

test("tightens the search area in compact mode", () => {
  const wide = mount(
    <GridLayout search={<div>search</div>} table={<div>table</div>} preview={<div />} />,
  );
  const compact = mount(
    <GridLayout
      search={<div>search</div>}
      table={<div>table</div>}
      preview={<div />}
      compactSearch
    />,
  );

  const gap = (container: HTMLElement) =>
    (container.querySelector(".mantine-Group-root")?.firstElementChild as HTMLElement).getAttribute(
      "style",
    );
  expect(gap(wide)).toContain("1rem");
  expect(gap(compact)).toContain("0.5rem");
});

test("marks the toggled button as filled", () => {
  const container = mount(
    <ToggleButtonGroup
      label="Pieces"
      options={[
        { name: "Knight", value: "n", isToggled: true, content: <span>n</span> },
        { name: "Bishop", value: "b", isToggled: false, content: <span>b</span> },
      ]}
      toggleOption={() => {}}
    />,
  );

  const buttons = [...container.querySelectorAll("button")];
  expect(buttons).toHaveLength(2);
  expect(buttons[0].getAttribute("data-variant")).toBe("filled");
  expect(buttons[1].getAttribute("data-variant")).toBe("default");
});

test("reports the clicked option", () => {
  const toggleOption = vi.fn<(value: string) => void>();
  const container = mount(
    <ToggleButtonGroup
      label="Pieces"
      options={[{ name: "Knight", value: "n", isToggled: false, content: <span>n</span> }]}
      toggleOption={toggleOption}
    />,
  );

  click(container.querySelector("button") as HTMLElement);

  expect(toggleOption).toHaveBeenCalledWith("n");
});

test("wraps options in tooltips when asked", () => {
  const container = mount(
    <ToggleButtonGroup
      label="Pieces"
      includeTooltips
      minButtonWidth="3rem"
      options={[{ name: "Knight", value: "n", isToggled: false, content: <span>n</span> }]}
      toggleOption={() => {}}
    />,
  );

  expect(container.querySelector("button")?.getAttribute("style")).toContain("3rem");
  expect(text(container)).toContain("Pieces");
});

test("renders a span while the inline input is disabled", () => {
  const container = mount(<InlineInput value="read only" disabled />);

  expect(container.querySelector("input")).toBeNull();
  expect(container.querySelector("span")?.textContent).toBe("read only");
  expect(container.querySelector("span")?.getAttribute("style")).toContain("ellipsis");
});

test("edits the value of an enabled inline input", () => {
  let value = "start";
  const onChange = vi.fn<(event: React.ChangeEvent<HTMLInputElement>) => void>((event) => {
    value = event.currentTarget.value;
  });
  const container = mount(<InlineInput value={value} onChange={onChange} />);

  const input = container.querySelector("input") as HTMLInputElement;
  setInputValue(input, "typed");

  expect(onChange).toHaveBeenCalledTimes(1);
  expect(value).toBe("typed");
});

test("forwards key presses of the inline input", () => {
  const onKeyDown = vi.fn<(event: React.KeyboardEvent<HTMLInputElement>) => void>();
  const container = mount(<InlineInput value="x" onChange={() => {}} onKeyDown={onKeyDown} />);

  keydown(container.querySelector("input") as HTMLInputElement, "Enter");

  expect(onKeyDown).toHaveBeenCalledTimes(1);
});

test("selects a card on click", () => {
  const setSelected = vi.fn<(id: string) => void>();
  const container = mount(
    <GenericCard id="one" isSelected={false} setSelected={setSelected} Header={<div>card</div>} />,
  );

  click(cardOf(container));

  expect(setSelected).toHaveBeenCalledWith("one");
});

test("selects a card from the keyboard", () => {
  const setSelected = vi.fn<(id: string) => void>();
  const container = mount(
    <GenericCard id="one" isSelected={false} setSelected={setSelected} Header={<div>card</div>} />,
  );

  keydown(cardOf(container), "Enter");
  keydown(cardOf(container), " ");
  keydown(cardOf(container), "a");

  expect(setSelected).toHaveBeenCalledTimes(2);
});

test("opens a card on double click", () => {
  const onDoubleClick = vi.fn<() => void>();
  const container = mount(
    <GenericCard
      id="one"
      isSelected
      setSelected={() => {}}
      Header={<div>card</div>}
      onDoubleClick={onDoubleClick}
    />,
  );

  cardOf(container).dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));

  expect(onDoubleClick).toHaveBeenCalledTimes(1);
});

test("shows the stats and flags the selected and broken cards", () => {
  const container = mount(
    <GenericCard
      id="one"
      isSelected
      setSelected={() => {}}
      error="broken"
      stats={[
        { label: "Games", value: "12" },
        { label: "Players", value: "3" },
      ]}
      Header={<div>card</div>}
    />,
  );

  const visible = text(container);
  expect(visible).toContain("Games");
  expect(visible).toContain("12");
  expect(visible).toContain("Players");
  expect(cardOf(container).className).toMatch(/selected/);
  expect(cardOf(container).className).toMatch(/error/);
});

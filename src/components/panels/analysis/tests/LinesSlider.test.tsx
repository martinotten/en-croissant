import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import LinesSlider from "@/components/panels/analysis/LinesSlider";
import { click, render } from "@/tests/harness";

function mount(value: number) {
  const setValue = vi.fn<(value: number) => void>();
  const { container } = render(
    <MantineProvider>
      <LinesSlider value={value} setValue={setValue} />
    </MantineProvider>,
  );
  return { setValue, container, inputs: [...container.querySelectorAll("input")] };
}

test("offers one to five lines", () => {
  const { inputs } = mount(2);

  expect(inputs.map((input) => input.value)).toEqual(["1", "2", "3", "4", "5"]);
});

test("marks the current value", () => {
  const { inputs } = mount(3);

  expect(inputs[2].checked).toBe(true);
});

test("reports the picked value as a number", () => {
  const { setValue, inputs } = mount(1);

  click(inputs[4]);

  expect(setValue).toHaveBeenCalledWith(5);
});

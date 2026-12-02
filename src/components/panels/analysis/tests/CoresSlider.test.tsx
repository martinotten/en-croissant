import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import CoresSlider from "@/components/panels/analysis/CoresSlider";
import { click, render } from "@/tests/harness";

function withHardwareConcurrency(cores: number) {
  vi.spyOn(navigator, "hardwareConcurrency", "get").mockReturnValue(cores);
}

function mount(value: number) {
  const setValue = vi.fn<(value: number) => void>();
  const { container } = render(
    <MantineProvider>
      <CoresSlider value={value} setValue={setValue} />
    </MantineProvider>,
  );
  return { setValue, inputs: [...container.querySelectorAll("input")] };
}

test("offers powers of two up to the core count", () => {
  withHardwareConcurrency(8);

  expect(mount(1).inputs.map((input) => input.value)).toEqual(["1", "2", "4", "8"]);
});

test("keeps a configured core count that is not a power of two", () => {
  withHardwareConcurrency(4);

  expect(mount(3).inputs.map((input) => input.value)).toEqual(["1", "2", "3", "4"]);
});

test("does not add zero cores to the list", () => {
  withHardwareConcurrency(4);

  expect(mount(0).inputs.map((input) => input.value)).toEqual(["1", "2", "4"]);
});

test("reports the picked core count as a number", () => {
  withHardwareConcurrency(4);
  const { setValue, inputs } = mount(1);

  click(inputs[2]);

  expect(setValue).toHaveBeenCalledWith(4);
});

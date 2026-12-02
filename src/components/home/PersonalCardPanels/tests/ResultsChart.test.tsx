import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import ResultsChart from "@/components/home/PersonalCardPanels/ResultsChart";
import { render } from "@/tests/harness";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (key: string, opts?: { count?: number }) => `${key}:${opts?.count}`,
  }),
}));

function sections(won: number, draw: number, lost: number, size = "md") {
  const { container } = render(
    <MantineProvider>
      <ResultsChart won={won} draw={draw} lost={lost} size={size} />
    </MantineProvider>,
  );
  return [...container.querySelectorAll(".mantine-Progress-section")];
}

function widths(elements: Element[]) {
  return elements.map((element) =>
    Number.parseFloat(element.getAttribute("style") ?? "").toFixed(1),
  );
}

test("splits the bar by the win, draw and loss share", () => {
  const parts = sections(50, 25, 25);

  expect(parts).toHaveLength(3);
  expect(parts.map((part) => part.getAttribute("style"))).toEqual([
    expect.stringContaining("50%"),
    expect.stringContaining("25%"),
    expect.stringContaining("25%"),
  ]);
});

test("treats an empty career as one game so nothing divides by zero", () => {
  const { container } = render(
    <MantineProvider>
      <ResultsChart won={0} draw={0} lost={0} size="md" />
    </MantineProvider>,
  );

  const parts = [...container.querySelectorAll(".mantine-Progress-section")];
  for (const part of parts) {
    expect(part.getAttribute("style")).toContain("0%");
  }
  expect(widths(parts)).toHaveLength(3);
});

test("uses the requested size", () => {
  const { container } = render(
    <MantineProvider>
      <ResultsChart won={1} draw={1} lost={1} size="xl" />
    </MantineProvider>,
  );

  const root = container.querySelector(".mantine-Progress-root");
  expect(root?.getAttribute("data-size")).toBe("xl");
});

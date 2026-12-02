import { MantineProvider } from "@mantine/core";
import { expect, test } from "vitest";
import SpeedBadge from "@/components/databases/SpeedBadge";
import type { Speed } from "@/utils/db";
import { render } from "@/tests/harness";

const COLORS: [Speed, string][] = [
  ["UltraBullet", "pink"],
  ["Bullet", "red"],
  ["Blitz", "yellow"],
  ["Rapid", "green"],
  ["Classical", "blue"],
  ["Correspondence", "violet"],
  ["Unknown", "gray"],
];

function renderBadge(speed: Speed) {
  const { container } = render(
    <MantineProvider>
      <SpeedBadge speed={speed} />
    </MantineProvider>,
  );
  return container.querySelector(".mantine-Badge-root") ?? container.firstElementChild;
}

test("labels the badge with the speed name", () => {
  for (const [speed] of COLORS) {
    expect(renderBadge(speed)?.textContent).toBe(speed);
  }
});

test.each(COLORS)("colours %s with %s", (speed, color) => {
  const badge = renderBadge(speed);
  const style = badge?.getAttribute("style") ?? "";

  // Mantine maps the colour prop to a CSS variable on the badge root.
  expect(style).toContain(`--badge-bg: var(--mantine-color-${color}-`);
});

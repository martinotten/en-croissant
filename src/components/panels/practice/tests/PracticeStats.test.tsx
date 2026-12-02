import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import {
  DeckStats,
  PracticeProgress,
  SessionStats,
} from "@/components/panels/practice/PracticeStats";
import { render, text } from "@/tests/harness";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

/** Count shown in the same card as the given label. */
function bucket(container: HTMLElement, label: string) {
  const card = [...container.querySelectorAll(".mantine-Paper-root")].find(
    (candidate) => candidate.firstElementChild?.textContent === label,
  );
  return card?.lastElementChild?.textContent ?? "";
}

function mount(ui: React.ReactElement) {
  const { container } = render(<MantineProvider>{ui}</MantineProvider>);
  return container;
}

test("shows the share of practiced positions", () => {
  const container = mount(
    <PracticeProgress stats={{ total: 40, practiced: 10, due: 20, unseen: 10 }} />,
  );

  expect(text(container)).toContain("25%");
});

test("splits the bar into practiced, due and unseen", () => {
  const container = mount(
    <PracticeProgress stats={{ total: 100, practiced: 25, due: 50, unseen: 25 }} />,
  );

  const sections = [...container.querySelectorAll(".mantine-Progress-section")];
  expect(sections).toHaveLength(3);
  expect(sections[0].getAttribute("style")).toContain("25%");
  expect(sections[1].getAttribute("style")).toContain("50%");
});

test("rounds the practiced share", () => {
  const container = mount(
    <PracticeProgress stats={{ total: 3, practiced: 1, due: 1, unseen: 1 }} />,
  );

  expect(text(container)).toContain("33%");
});

test("lists each deck bucket with its own count", () => {
  const container = mount(<DeckStats stats={{ total: 9, practiced: 4, due: 3, unseen: 2 }} />);

  expect(bucket(container, "Board.Practice.Practiced")).toBe("4");
  expect(bucket(container, "Board.Practice.Due")).toBe("3");
  expect(bucket(container, "Board.Practice.Unseen")).toBe("2");
});

test("shows the streak before anything was answered", () => {
  const container = mount(
    <SessionStats
      sessionStats={{
        mode: "anki",
        remainingPositions: [],
        correct: 0,
        incorrect: 0,
        streak: 7,
        bestStreak: 9,
      }}
    />,
  );

  const visible = text(container);
  expect(visible).toContain("Board.Practice.Streak");
  expect(visible).toContain("7");
  expect(visible).not.toContain("Board.Practice.Accuracy");
});

test("shows the accuracy once answers were given", () => {
  const container = mount(
    <SessionStats
      sessionStats={{
        mode: "full",
        remainingPositions: [3],
        correct: 3,
        incorrect: 1,
        streak: 0,
        bestStreak: 4,
      }}
    />,
  );

  const visible = text(container);
  expect(visible).toContain("Board.Practice.Accuracy");
  expect(visible).toContain("75%");
  expect(visible).toContain("Board.Practice.SessionCorrect");
  expect(visible).toContain("Board.Practice.SessionIncorrect");
});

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

test("lists the three deck buckets", () => {
  const container = mount(<DeckStats stats={{ total: 9, practiced: 4, due: 3, unseen: 2 }} />);

  const visible = text(container);
  expect(visible).toContain("Board.Practice.Practiced");
  expect(visible).toContain("4");
  expect(visible).toContain("Board.Practice.Due");
  expect(visible).toContain("3");
  expect(visible).toContain("Board.Practice.Unseen");
  expect(visible).toContain("2");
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

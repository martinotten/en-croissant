import { MantineProvider } from "@mantine/core";
import { beforeEach, expect, test, vi } from "vitest";
import type { ReactNode } from "react";
import RatingsPanel from "../../RatingsPanel";
import { render, text } from "@/tests/harness";
import type { PlayerGameInfo, StatsData } from "@/adapters/tauri/statsTypes";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (key: string) => key,
    i18n: { resolvedLanguage: "en" },
  }),
}));

const chartCalls = vi.hoisted(() => [] as { data?: unknown }[]);

vi.mock("recharts", async () => {
  const React = await import("react");
  return {
    ResponsiveContainer: ({ children }: { children?: ReactNode }) =>
      React.createElement(React.Fragment, null, children),
    LineChart: (props: { data?: unknown }) => {
      chartCalls.push(props);
      return React.createElement(React.Fragment, null);
    },
    CartesianGrid: () => null,
    XAxis: () => null,
    YAxis: () => null,
    Tooltip: () => null,
    Line: () => null,
  };
});

function game(isoDate: string, playerElo: number, timeControl = "100+10"): StatsData {
  return {
    date: isoDate,
    is_player_white: true,
    player_elo: playerElo,
    result: "Won",
    time_control: timeControl,
  };
}

const fixture: PlayerGameInfo = {
  site_stats_data: [
    {
      site: "Lichess",
      player: "acc1",
      data: [game("2026-01-10", 1500), game("2026-01-12", 1520), game("2026-01-15", 1490)],
    },
    {
      // Bullet time control (1+1 -> total 41): excluded by the rapid time-control filter.
      site: "Chess.com",
      player: "acc2",
      data: [game("2026-01-10", 1600, "1+1")],
    },
  ],
};

beforeEach(() => {
  chartCalls.length = 0;
});

test("shows Latest/Highest/Change", () => {
  const { container } = render(
    <MantineProvider>
      <RatingsPanel playerName="player1" info={fixture} isDatabase={false} />
    </MantineProvider>,
  );

  const body = text(container);
  expect(body).toContain("Home.Personal.Latest");
  expect(body).toContain("1490");
  expect(body).toContain("Home.Personal.Highest");
  expect(body).toContain("1520");
  expect(body).toContain("Home.Personal.Change");
  expect(body).toContain("-10");
});

test("shows the empty state when there are no ratings", () => {
  const { container } = render(
    <MantineProvider>
      <RatingsPanel playerName="player1" info={{ site_stats_data: [] }} isDatabase={false} />
    </MantineProvider>,
  );

  expect(text(container)).toContain("Home.Personal.NoRatings");
});

test("renders the chart with the rating data", () => {
  render(
    <MantineProvider>
      <RatingsPanel playerName="player1" info={fixture} isDatabase={false} />
    </MantineProvider>,
  );

  expect(chartCalls.length).toBeGreaterThan(0);
  const data = chartCalls.at(-1)!.data as { date: number; player_elo: number | null }[];
  expect(data).toHaveLength(3);
  expect(data[0].player_elo).toBe(1500);
  expect(data[2].player_elo).toBe(1490);
});

test("isDatabase=false shows the website/time-control selectors", () => {
  const { container } = render(
    <MantineProvider>
      <RatingsPanel playerName="player1" info={fixture} isDatabase={false} />
    </MantineProvider>,
  );

  expect(text(container)).toContain("Home.Personal.Website");
  expect(container.querySelector('[aria-label="Board.Database.TimeControl"]')).not.toBeNull();
});

test("isDatabase=true hides the selectors", () => {
  const { container } = render(
    <MantineProvider>
      <RatingsPanel playerName="player1" info={fixture} isDatabase />
    </MantineProvider>,
  );

  expect(text(container)).not.toContain("Home.Personal.Website");
  expect(container.querySelector('[aria-label="Board.Database.TimeControl"]')).toBeNull();
});

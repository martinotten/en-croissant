import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { expect, test, vi } from "vitest";
import DateRangeTabs, { DateRange } from "@/components/home/PersonalCardPanels/DateRangeTabs";
import TimeRangeSlider from "@/components/home/PersonalCardPanels/TimeRangeSlider";
import LocalOptionsPanel from "@/components/panels/database/options/LocalOptionsPanel";
import { currentLocalOptionsAtom } from "@/state/atoms/databasePanel";
import { click, render, text } from "@/tests/harness";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (key: string, options?: { count?: number }) =>
      options?.count ? `${key}#${options.count}` : key,
    i18n: { resolvedLanguage: "en-GB" },
  }),
}));

vi.mock("@/components/databases/GameFilters", () => ({
  GameFilters: ({
    file,
    query,
    setQuery,
    hidePositionSearch,
    alwaysExpanded,
  }: {
    file: string;
    query: { player: string | null; minRating?: number };
    setQuery: (query: unknown) => void;
    hidePositionSearch: boolean;
    alwaysExpanded: boolean;
  }) => (
    <div>
      <div>{`filters:${file}:${hidePositionSearch ? "noPosition" : "position"}:${
        alwaysExpanded ? "expanded" : "collapsed"
      }`}</div>
      <div>{`player:${query.player}`}</div>
      <button type="button" onClick={() => setQuery({ ...query, player: "Bob" })}>
        set-player
      </button>
    </div>
  ),
}));

function mount(ui: React.ReactElement, store = createStore()) {
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>{ui}</Provider>
    </MantineProvider>,
  );
  return { container, store };
}

test("offers the five date ranges", () => {
  const { container } = mount(<DateRangeTabs timeRange={null} onTimeRangeChange={() => {}} />);

  const visible = text(container);
  for (const label of [
    "Home.Personal.Days#7",
    "Home.Personal.Days#30",
    "Home.Personal.Days#90",
    "Home.Personal.OneYear",
    "Home.Personal.AllTime",
  ]) {
    expect(visible).toContain(label);
  }
});

test("reports the picked date range", () => {
  const onTimeRangeChange = vi.fn<(value: string | null) => void>();
  const { container } = mount(
    <DateRangeTabs timeRange={null} onTimeRangeChange={onTimeRangeChange} />,
  );

  const tab = [...container.querySelectorAll("button")].find(
    (candidate) => candidate.textContent === "Home.Personal.OneYear",
  ) as HTMLElement;
  click(tab);

  expect(onTimeRangeChange).toHaveBeenCalledWith(DateRange.OneYear);
});

test("honours a controlled time range", () => {
  const { container } = mount(
    <DateRangeTabs timeRange={DateRange.ThirtyDays} onTimeRangeChange={() => {}} />,
  );

  const active = container.querySelector("[aria-selected='true']");
  expect(active?.textContent).toBe("Home.Personal.Days#30");
});

test("gives the slider one thumb per end of the range", () => {
  const onDateRangeChange = vi.fn<(range: { start: number; end: number }) => void>();
  const dates = [1700000000000, 1700086400000, 1700172800000];
  const { container } = mount(
    <TimeRangeSlider ratingDates={dates} onDateRangeChange={onDateRangeChange} />,
  );

  const thumbs = [...container.querySelectorAll("[role='slider']")];
  expect(thumbs).toHaveLength(2);
  expect(thumbs[0].getAttribute("aria-label")).toBe("Common.StartDate");
  expect(thumbs[1].getAttribute("aria-label")).toBe("Common.EndDate");
  expect(thumbs[1].getAttribute("aria-valuemax")).toBe("2");
});

test("takes its ends from a controlled range", () => {
  const { container } = mount(
    <TimeRangeSlider
      ratingDates={[1, 2, 3, 4]}
      dateRange={{ start: 1, end: 2 }}
      onDateRangeChange={() => {}}
    />,
  );

  const thumbs = [...container.querySelectorAll("[role='slider']")];
  expect(thumbs[0].getAttribute("aria-valuenow")).toBe("1");
  expect(thumbs[1].getAttribute("aria-valuenow")).toBe("2");
});

test("survives a single date point", () => {
  const { container } = mount(
    <TimeRangeSlider ratingDates={[1700000000000]} onDateRangeChange={() => {}} />,
  );

  const thumbs = [...container.querySelectorAll("[role='slider']")];
  expect(thumbs[0].getAttribute("aria-valuemax")).toBe("0");
});

test("wires the game filters' player changes back to the options atom", () => {
  const store = createStore();
  store.set(currentLocalOptionsAtom, {
    player: "Alice",
    tournament: null,
    white: null,
    black: null,
    result: null,
    date: null,
    position: null,
  } as never);
  const { container } = mount(<LocalOptionsPanel file="db.duckdb" />, store);

  click(
    [...container.querySelectorAll("button")].find(
      (b) => b.textContent === "set-player",
    ) as HTMLElement,
  );

  expect((store.get(currentLocalOptionsAtom) as { player?: string }).player).toBe("Bob");
  expect(text(container)).toContain("player:Bob");
});

test("hands the local filter options to the game filters", () => {
  const store = createStore();
  store.set(currentLocalOptionsAtom, {
    player: "Alice",
    tournament: null,
    white: null,
    black: null,
    result: null,
    date: null,
    position: null,
  } as never);
  const { container } = mount(<LocalOptionsPanel file="db.duckdb" />, store);

  expect(text(container)).toContain("filters:db.duckdb:noPosition:expanded");
  expect(text(container)).toContain("player:Alice");
});

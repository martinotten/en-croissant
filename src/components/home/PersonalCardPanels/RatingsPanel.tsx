import { Center, Divider, Group, Stack, Text } from "@mantine/core";
import { useMemo, useState } from "react";
import type { PlayerGameInfo } from "@/bindings";
import {
  getRatingDateBounds,
  getRatingRangeIndices,
  type RatingDateBounds,
} from "@/utils/ratingRange";
import { useTranslation } from "react-i18next";
import DateRangeTabs, { DateRange } from "./DateRangeTabs";
import TimeControlSelector from "./TimeControlSelector";
import TimeRangeSlider from "./TimeRangeSlider";
import WebsiteAccountSelector from "./WebsiteAccountSelector";
import classes from "../PersonalCard.module.css";
import {
  buildRatingSeries,
  chartDataWithGaps,
  collectRatingDates,
  filterGamesInRange,
  playerEloDomain,
  summarizeRatings,
} from "./ratings/ratingData";
import RatingChart from "./ratings/RatingChart";
import RatingSummary from "./ratings/RatingSummary";

function RatingsPanel({
  playerName,
  info,
  isDatabase,
}: {
  playerName: string;
  info: PlayerGameInfo;
  isDatabase?: boolean;
}) {
  const { t, i18n } = useTranslation();
  const formatDate = (date: number, options: Intl.DateTimeFormatOptions) =>
    new Date(date).toLocaleDateString(i18n.resolvedLanguage, options);
  const [dateRange, setDateRange] = useState<string | null>(DateRange.AllTime);
  const [timeControl, setTimeControl] = useState<string | null>(null);
  const [website, setWebsite] = useState<string | null>(null);
  const [account, setAccount] = useState<string | null>("All accounts");
  const [customTimeRange, setTimeRange] = useState<RatingDateBounds | null>(null);

  const dates = useMemo(
    () => collectRatingDates(info.site_stats_data, { website, account, timeControl }),
    [info.site_stats_data, website, account, timeControl],
  );

  const { start: rangeStart, end: rangeEnd } = getRatingDateBounds(
    dateRange,
    dates,
    customTimeRange,
  );
  const timeRange = getRatingRangeIndices(dates, { start: rangeStart, end: rangeEnd });
  const ratingData = useMemo(
    () =>
      buildRatingSeries(
        filterGamesInRange(info.site_stats_data, {
          website,
          account,
          timeControl,
          rangeStart,
          rangeEnd,
        }),
      ),
    [info.site_stats_data, website, account, timeControl, rangeStart, rangeEnd],
  );

  const { first, last, peak, change } = useMemo(() => summarizeRatings(ratingData), [ratingData]);
  const chartData = useMemo(() => chartDataWithGaps(ratingData), [ratingData]);
  const eloDomain = useMemo(() => playerEloDomain(ratingData), [ratingData]);

  return (
    <Stack gap="sm" className={classes.ratings}>
      {!isDatabase && (
        <Group grow>
          <WebsiteAccountSelector
            playerName={playerName}
            onWebsiteChange={setWebsite}
            onAccountChange={setAccount}
            allowAll={false}
          />
          <TimeControlSelector
            onTimeControlChange={setTimeControl}
            website={website}
            allowAll={false}
          />
        </Group>
      )}
      <Stack gap="xs">
        <Group justify="space-between" gap="xs">
          <DateRangeTabs timeRange={dateRange} onTimeRangeChange={setDateRange} />
          {first && last && (
            <Text c="dimmed" size="xs">
              {formatDate(rangeStart, { month: "short", day: "numeric", year: "numeric" })} –{" "}
              {formatDate(rangeEnd, { month: "short", day: "numeric", year: "numeric" })}
            </Text>
          )}
        </Group>
        {dates.length > 1 && timeRange && (
          <TimeRangeSlider
            ratingDates={dates}
            dateRange={timeRange}
            onDateRangeChange={(range) => {
              setDateRange(null);
              setTimeRange({ start: dates[range.start], end: dates[range.end] });
            }}
          />
        )}
      </Stack>

      <Divider />
      <Group justify="space-between" gap="sm">
        <Text fw={500} size="sm">
          {t("Home.Personal.RatingHistory")}
        </Text>
        <RatingSummary first={first} last={last} peak={peak} change={change} t={t} />
      </Group>
      {ratingData.length > 0 && (
        <>
          <RatingChart
            chartData={chartData}
            rangeStart={rangeStart}
            rangeEnd={rangeEnd}
            first={first}
            last={last}
            playerEloDomain={eloDomain}
            formatDate={formatDate}
          />
          <Text c="dimmed" size="xs">
            {t("Home.Personal.RatingDates", {
              count: ratingData.length,
              formattedCount: ratingData.length.toLocaleString(i18n.resolvedLanguage),
            })}
          </Text>
        </>
      )}
      {ratingData.length === 0 && (
        <Center className={classes.ratingsChart}>
          <Text c="dimmed" size="sm">
            {t("Home.Personal.NoRatings")}
          </Text>
        </Center>
      )}
    </Stack>
  );
}

export default RatingsPanel;

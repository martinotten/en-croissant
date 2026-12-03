import { Box } from "@mantine/core";
import { useTranslation } from "react-i18next";
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { tooltipContentStyle, tooltipCursorStyle } from "../RatingsPanel.styles";
import classes from "../../PersonalCard.module.css";
import type { ChartPoint, RatingPoint } from "./ratingData";

export type FormatDate = (date: number, options: Intl.DateTimeFormatOptions) => string;

interface RatingChartProps {
  chartData: ChartPoint[];
  rangeStart: number;
  rangeEnd: number;
  first: RatingPoint | undefined;
  last: RatingPoint | undefined;
  playerEloDomain: [number, number] | null;
  formatDate: FormatDate;
}

function RatingChart({
  chartData,
  rangeStart,
  rangeEnd,
  first,
  last,
  playerEloDomain,
  formatDate,
}: RatingChartProps) {
  const { t } = useTranslation();
  return (
    <Box className={classes.ratingsChart}>
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={chartData} margin={{ top: 8, right: 8, bottom: 0, left: -20 }}>
          <CartesianGrid
            stroke="var(--mantine-color-default-border)"
            strokeOpacity={0.5}
            vertical={false}
          />
          <XAxis
            dataKey="date"
            domain={
              rangeStart === rangeEnd
                ? [rangeStart - 86400000, rangeEnd + 86400000]
                : [rangeStart, rangeEnd]
            }
            tickFormatter={(date) =>
              formatDate(
                date,
                first && last && last.date - first.date < 90 * 86400000
                  ? { month: "short", day: "numeric" }
                  : { month: "short", year: "numeric" },
              )
            }
            ticks={first && last && first.date === last.date ? [first.date] : undefined}
            type="number"
            axisLine={false}
            tickLine={false}
            minTickGap={70}
            tick={{ fontSize: 11 }}
            tickMargin={8}
          />
          <YAxis
            domain={playerEloDomain ?? undefined}
            tickLine={false}
            axisLine={false}
            tick={{ fontSize: 11 }}
            allowDecimals={false}
          />
          <Tooltip
            contentStyle={tooltipContentStyle}
            cursor={tooltipCursorStyle}
            labelFormatter={(label) =>
              formatDate(Number(label), { month: "short", day: "numeric", year: "numeric" })
            }
          />
          <Line
            name={t("Home.Personal.Rating")}
            dataKey="player_elo"
            stroke="var(--mantine-primary-color-4)"
            strokeWidth={1.5}
            strokeOpacity={0.9}
            dot={first && last && first.date === last.date ? { r: 4 } : false}
            activeDot={{ r: 4 }}
            connectNulls={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </Box>
  );
}

export default RatingChart;

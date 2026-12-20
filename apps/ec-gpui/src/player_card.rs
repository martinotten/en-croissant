//! Shared rich player profile card used by the database Players tab and the
//! Accounts personal panel (React `PersonalCard.tsx`, `PlayerCard.tsx`,
//! `PersonalCardPanels/*`, `FideInfo.tsx`).
//!
//! Contains pure statistics helpers (game/activity aggregation, rating series
//! and date-range bounds, FIDE name matching) plus the GPUI panel with
//! Overview / Ratings / Openings tabs, website/account and time-control
//! selectors, the FIDE header and the shared FIDE info dialog.

use crate::Workspace;
use crate::fide::{FideDialog, FideSummary};
use crate::i18n::text as t;
use crate::theme;
use crate::ui::{icon, icon_button, primary_button, segment, segment_group, tooltip_owned};
use chrono::{Datelike, NaiveDate};
use ec_accounts::{CancelToken, FidePlayer};
use ec_db::{GameOutcome, SiteStatsData, StatsData};
use gpui::{Context, Div, Role, Stateful, div, prelude::*, px, relative};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PlayerTab {
    Overview,
    Ratings,
    Openings,
}

impl PlayerTab {
    pub(crate) fn key(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Ratings => "ratings",
            Self::Openings => "openings",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Ratings => "Ratings",
            Self::Openings => "Openings",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum RatingDateRange {
    Days7,
    Days30,
    Days90,
    OneYear,
    AllTime,
}

impl RatingDateRange {
    pub(crate) const ALL: [Self; 5] = [
        Self::Days7,
        Self::Days30,
        Self::Days90,
        Self::OneYear,
        Self::AllTime,
    ];

    pub(crate) fn key(self) -> &'static str {
        match self {
            Self::Days7 => "7d",
            Self::Days30 => "30d",
            Self::Days90 => "90d",
            Self::OneYear => "1y",
            Self::AllTime => "all",
        }
    }

    pub(crate) fn label(self) -> String {
        match self {
            Self::Days7 => t("7 days").replace("{count}", "7"),
            Self::Days30 => t("30 days").replace("{count}", "30"),
            Self::Days90 => t("90 days").replace("{count}", "90"),
            Self::OneYear => t("1 year").to_string(),
            Self::AllTime => t("All time").to_string(),
        }
    }

    fn days(self) -> Option<i64> {
        match self {
            Self::Days7 => Some(7),
            Self::Days30 => Some(30),
            Self::Days90 => Some(90),
            Self::OneYear => Some(365),
            Self::AllTime => None,
        }
    }
}

pub(crate) struct PlayerCardState {
    pub(crate) tab: PlayerTab,
    pub(crate) overview_time_control: String,
    pub(crate) ratings_time_control: String,
    pub(crate) website: String,
    pub(crate) account: String,
    pub(crate) date_range: RatingDateRange,
    pub(crate) selected_year: Option<String>,
    pub(crate) opening_white: bool,
    pub(crate) fide_dialog: Option<FideDialog>,
    pub(crate) fide_query: Option<String>,
    pub(crate) fide_generation: u64,
    pub(crate) fide_match: Option<FideSummary>,
}

impl Default for PlayerCardState {
    fn default() -> Self {
        Self {
            tab: PlayerTab::Overview,
            overview_time_control: "any".into(),
            ratings_time_control: "any".into(),
            website: "All websites".into(),
            account: "All accounts".into(),
            date_range: RatingDateRange::AllTime,
            selected_year: None,
            opening_white: true,
            fide_dialog: None,
            fide_query: None,
            fide_generation: 0,
            fide_match: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlayerCardSource {
    Database,
    Accounts,
}

impl PlayerCardSource {
    fn prefix(self) -> &'static str {
        match self {
            Self::Database => "db-player",
            Self::Accounts => "personal",
        }
    }
}

pub(crate) struct PlayerCardData<'a> {
    pub name: &'a str,
    pub sites: &'a [SiteStatsData],
    pub is_database: bool,
    pub websites: Vec<String>,
    pub opening_file: Option<std::path::PathBuf>,
}

// ---------------------------------------------------------------------------
// Pure data helpers
// ---------------------------------------------------------------------------

pub(crate) fn get_time_control(website: &str, time_control: &str) -> &'static str {
    if time_control.starts_with("1/") {
        return "daily";
    }
    if time_control == "-" {
        return "correspondence";
    }
    let mut pieces = time_control.split('+');
    let initial: f64 = pieces.next().unwrap_or("0").trim().parse().unwrap_or(0.0);
    let increment: f64 = pieces.next().unwrap_or("0").trim().parse().unwrap_or(0.0);
    let total = initial + increment * 40.0;
    if website == "Chess.com" {
        if total < 180.0 {
            "bullet"
        } else if total <= 500.0 {
            "blitz"
        } else {
            "rapid"
        }
    } else if total < 30.0 {
        "ultra_bullet"
    } else if total < 180.0 {
        "bullet"
    } else if total < 480.0 {
        "blitz"
    } else if total < 1500.0 {
        "rapid"
    } else {
        "classical"
    }
}

pub(crate) fn time_control_label(key: &str) -> &'static str {
    match key {
        "any" => "All",
        "ultra_bullet" => "UltraBullet",
        "bullet" => "Bullet",
        "blitz" => "Blitz",
        "rapid" => "Rapid",
        "classical" => "Classical",
        "daily" => "Daily",
        "correspondence" => "Correspondence",
        _ => "All",
    }
}

pub(crate) fn normalize_fide_name(name: &str) -> String {
    let collapsed = name.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(",")
        .to_lowercase()
}

pub(crate) fn is_matching_fide_player(query: &str, player: &FidePlayer) -> bool {
    let trimmed = query.trim();
    if !trimmed.is_empty() && trimmed.chars().all(|ch| ch.is_ascii_digit()) {
        let id = player
            .extra
            .get("id")
            .and_then(|value| match value {
                serde_json::Value::String(text) => Some(text.clone()),
                serde_json::Value::Number(number) => Some(number.to_string()),
                _ => None,
            })
            .unwrap_or_default();
        return id == trimmed;
    }
    normalize_fide_name(&player.name) == normalize_fide_name(trimmed)
}

fn matches_site_account(entry: &SiteStatsData, website: &str, account: &str) -> bool {
    let website_match =
        website.is_empty() || website == "All websites" || entry.site.eq_ignore_ascii_case(website);
    let account_match = account.is_empty() || account == "All accounts" || entry.player == account;
    website_match && account_match
}

fn matches_time_control(site: &str, game: &StatsData, time_control: &str) -> bool {
    time_control.is_empty()
        || time_control == "any"
        || get_time_control(site, &game.time_control) == time_control
}

pub(crate) fn filtered_games<'a>(
    sites: &'a [SiteStatsData],
    website: &str,
    account: &str,
    time_control: &str,
) -> Vec<(&'a str, &'a StatsData)> {
    let mut games = Vec::new();
    for entry in sites {
        if !matches_site_account(entry, website, account) {
            continue;
        }
        for game in &entry.data {
            if matches_time_control(&entry.site, game, time_control) {
                games.push((entry.site.as_str(), game));
            }
        }
    }
    games
}

pub(crate) fn parse_game_date(date: &str) -> Option<NaiveDate> {
    let normalized = date.replace('.', "-");
    NaiveDate::parse_from_str(&normalized, "%Y-%m-%d").ok()
}

pub(crate) fn date_days(date: NaiveDate) -> i64 {
    let epoch = NaiveDate::from_ymd_opt(1970, 1, 1).expect("valid epoch");
    date.signed_duration_since(epoch).num_days()
}

pub(crate) fn format_days(days: i64) -> String {
    let epoch = NaiveDate::from_ymd_opt(1970, 1, 1).expect("valid epoch");
    let date = epoch + chrono::Duration::days(days);
    format!("{:04}-{:02}-{:02}", date.year(), date.month(), date.day())
}

pub(crate) fn today_days() -> i64 {
    date_days(chrono::Utc::now().date_naive())
}

pub(crate) fn collect_rating_dates(
    sites: &[SiteStatsData],
    website: &str,
    account: &str,
    time_control: &str,
) -> Vec<i64> {
    let mut dates: Vec<i64> = Vec::new();
    for entry in sites {
        if !matches_site_account(entry, website, account) {
            continue;
        }
        for game in &entry.data {
            if game.player_elo <= 0 || !matches_time_control(&entry.site, game, time_control) {
                continue;
            }
            if let Some(date) = parse_game_date(&game.date) {
                let days = date_days(date);
                if !dates.contains(&days) {
                    dates.push(days);
                }
            }
        }
    }
    dates.sort_unstable();
    dates
}

pub(crate) fn rating_date_bounds(
    range: RatingDateRange,
    dates: &[i64],
    now_days: i64,
) -> (i64, i64) {
    match range.days() {
        Some(days) => (now_days - days, now_days),
        None => (
            dates.first().copied().unwrap_or(i64::MAX),
            dates.last().copied().unwrap_or(i64::MIN),
        ),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RatingPoint {
    pub day: i64,
    pub elo: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) struct RatingSummary {
    pub first: Option<RatingPoint>,
    pub last: Option<RatingPoint>,
    pub peak: i32,
    pub change: i32,
}

pub(crate) fn build_rating_series(games: &[&StatsData]) -> Vec<RatingPoint> {
    let mut points: std::collections::BTreeMap<i64, i32> = std::collections::BTreeMap::new();
    for game in games {
        if game.player_elo <= 0 {
            continue;
        }
        let Some(date) = parse_game_date(&game.date) else {
            continue;
        };
        let day = date_days(date);
        points
            .entry(day)
            .and_modify(|elo| *elo = (*elo).max(game.player_elo))
            .or_insert(game.player_elo);
    }
    points
        .into_iter()
        .map(|(day, elo)| RatingPoint { day, elo })
        .collect()
}

pub(crate) fn filter_rating_games<'a>(
    sites: &'a [SiteStatsData],
    website: &str,
    account: &str,
    time_control: &str,
    start: i64,
    end: i64,
) -> Vec<&'a StatsData> {
    let mut games = Vec::new();
    for entry in sites {
        if !matches_site_account(entry, website, account) {
            continue;
        }
        for game in &entry.data {
            if game.player_elo <= 0 || !matches_time_control(&entry.site, game, time_control) {
                continue;
            }
            if let Some(date) = parse_game_date(&game.date) {
                let day = date_days(date);
                if day >= start && day <= end {
                    games.push(game);
                }
            }
        }
    }
    games
}

pub(crate) fn summarize_ratings(series: &[RatingPoint]) -> RatingSummary {
    let first = series.first().copied();
    let last = series.last().copied();
    let peak = series.iter().map(|point| point.elo).max().unwrap_or(0);
    let change = match (first, last) {
        (Some(first), Some(last)) => last.elo - first.elo,
        _ => 0,
    };
    RatingSummary {
        first,
        last,
        peak,
        change,
    }
}

const GAP_THRESHOLD_DAYS: i64 = 183;

/// Inserts `None` gap markers when consecutive rating points are more than
/// 183 days apart, matching React's `chartDataWithGaps`.
pub(crate) fn chart_series_with_gaps(series: &[RatingPoint]) -> Vec<Option<RatingPoint>> {
    let mut out = Vec::new();
    for (index, point) in series.iter().enumerate() {
        if index > 0 && point.day - series[index - 1].day > GAP_THRESHOLD_DAYS {
            out.push(None);
        }
        out.push(Some(*point));
    }
    out
}

pub(crate) fn player_elo_domain(series: &[RatingPoint]) -> Option<(i32, i32)> {
    if series.is_empty() {
        return None;
    }
    let min = series.iter().map(|point| point.elo).min().unwrap_or(0);
    let max = series.iter().map(|point| point.elo).max().unwrap_or(0);
    Some(((min / 50) * 50, ((max + 49) / 50) * 50))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ActivityRow {
    pub name: String,
    pub count: u32,
    pub won: u32,
    pub draw: u32,
    pub lost: u32,
}

pub(crate) fn activity_by_month(games: &[(&str, &StatsData)]) -> Vec<ActivityRow> {
    let mut months: std::collections::BTreeMap<String, ActivityRow> =
        std::collections::BTreeMap::new();
    for (_, game) in games {
        let date = game.date.replace('.', "-");
        if date.len() < 7 || date.as_bytes().get(4) != Some(&b'-') {
            continue;
        }
        let key = date[..7].to_string();
        let row = months.entry(key.clone()).or_insert_with(|| ActivityRow {
            name: key,
            count: 0,
            won: 0,
            draw: 0,
            lost: 0,
        });
        row.count += 1;
        match game.result {
            GameOutcome::Won => row.won += 1,
            GameOutcome::Drawn => row.draw += 1,
            GameOutcome::Lost => row.lost += 1,
        }
    }
    months.into_values().collect()
}

pub(crate) fn merge_activity_years(rows: &[ActivityRow]) -> Vec<ActivityRow> {
    let mut years: std::collections::BTreeMap<String, ActivityRow> =
        std::collections::BTreeMap::new();
    for row in rows {
        if row.name.len() < 4 {
            continue;
        }
        let year = row.name[..4].to_string();
        let entry = years.entry(year.clone()).or_insert_with(|| ActivityRow {
            name: year,
            count: 0,
            won: 0,
            draw: 0,
            lost: 0,
        });
        entry.count += row.count;
        entry.won += row.won;
        entry.draw += row.draw;
        entry.lost += row.lost;
    }
    years.into_values().collect()
}

pub(crate) fn activity_rows(
    games: &[(&str, &StatsData)],
    selected_year: Option<&str>,
) -> Vec<ActivityRow> {
    let months = activity_by_month(games);
    if let Some(year) = selected_year {
        return months
            .into_iter()
            .filter(|row| row.name.starts_with(year))
            .collect();
    }
    if months.len() > 36 {
        merge_activity_years(&months)
    } else {
        months
    }
}

// ---------------------------------------------------------------------------
// Workspace state access and actions
// ---------------------------------------------------------------------------

impl Workspace {
    pub(crate) fn player_card_state(&self, source: PlayerCardSource) -> &PlayerCardState {
        match source {
            PlayerCardSource::Database => self.databases_player_card_state(),
            PlayerCardSource::Accounts => self.accounts_player_card_state(),
        }
    }

    pub(crate) fn player_card_state_mut(
        &mut self,
        source: PlayerCardSource,
    ) -> &mut PlayerCardState {
        match source {
            PlayerCardSource::Database => self.databases_player_card_state_mut(),
            PlayerCardSource::Accounts => self.accounts_player_card_state_mut(),
        }
    }

    fn player_card_fide_slot(&mut self, source: PlayerCardSource) -> &mut Option<FideDialog> {
        &mut self.player_card_state_mut(source).fide_dialog
    }

    pub(crate) fn player_card_set_tab(
        &mut self,
        source: PlayerCardSource,
        tab: PlayerTab,
        cx: &mut Context<Self>,
    ) {
        self.player_card_state_mut(source).tab = tab;
        if source == PlayerCardSource::Accounts {
            self.accounts_personal_tab_changed(tab, cx);
        }
        cx.notify();
    }

    pub(crate) fn player_card_set_time_control(
        &mut self,
        source: PlayerCardSource,
        overview: bool,
        value: String,
        cx: &mut Context<Self>,
    ) {
        let state = self.player_card_state_mut(source);
        if overview {
            state.overview_time_control = value;
        } else {
            state.ratings_time_control = value;
        }
        cx.notify();
    }

    pub(crate) fn player_card_set_website(
        &mut self,
        source: PlayerCardSource,
        website: String,
        cx: &mut Context<Self>,
    ) {
        let state = self.player_card_state_mut(source);
        state.website = website;
        state.account = "All accounts".into();
        cx.notify();
    }

    pub(crate) fn player_card_set_account(
        &mut self,
        source: PlayerCardSource,
        account: String,
        cx: &mut Context<Self>,
    ) {
        self.player_card_state_mut(source).account = account;
        cx.notify();
    }

    pub(crate) fn player_card_set_date_range(
        &mut self,
        source: PlayerCardSource,
        range: RatingDateRange,
        cx: &mut Context<Self>,
    ) {
        self.player_card_state_mut(source).date_range = range;
        cx.notify();
    }

    pub(crate) fn player_card_set_year(
        &mut self,
        source: PlayerCardSource,
        year: Option<String>,
        cx: &mut Context<Self>,
    ) {
        self.player_card_state_mut(source).selected_year = year;
        cx.notify();
    }

    pub(crate) fn player_card_set_opening_color(
        &mut self,
        source: PlayerCardSource,
        white: bool,
        cx: &mut Context<Self>,
    ) {
        self.player_card_state_mut(source).opening_white = white;
        cx.notify();
    }

    pub(crate) fn player_card_open_fide_info(
        &mut self,
        source: PlayerCardSource,
        name: &str,
        cx: &mut Context<Self>,
    ) {
        let http = self.fide_http.clone();
        self.open_fide_lookup_in(
            move |view| view.player_card_fide_slot(source),
            name,
            "",
            http,
            cx,
        );
    }

    pub(crate) fn player_card_close_fide_info(
        &mut self,
        source: PlayerCardSource,
        cx: &mut Context<Self>,
    ) {
        self.close_fide_lookup_in(move |view| view.player_card_fide_slot(source));
        cx.notify();
    }

    pub(crate) fn player_card_overlay(
        &self,
        source: PlayerCardSource,
        cx: &mut Context<Self>,
    ) -> Option<Stateful<Div>> {
        let dialog = self.player_card_state(source).fide_dialog.as_ref()?;
        Some(crate::fide::fide_dialog_overlay(
            dialog,
            move |view, cx| view.player_card_close_fide_info(source, cx),
            cx,
        ))
    }

    pub(crate) fn player_card_start_fide_match(
        &mut self,
        source: PlayerCardSource,
        name: String,
        cx: &mut Context<Self>,
    ) {
        let state = self.player_card_state_mut(source);
        if state.fide_query.as_deref() == Some(name.as_str()) {
            return;
        }
        state.fide_query = Some(name.clone());
        state.fide_generation += 1;
        let generation = state.fide_generation;
        state.fide_match = None;
        if name.trim().is_empty() || !self.preferences.network_enabled {
            return;
        }
        let http = self.fide_http.clone();
        let agent = ec_accounts::api_user_agent(Some(env!("CARGO_PKG_VERSION")));
        let query = name.clone();
        let request_query = query.clone();
        let task = cx.background_spawn(async move {
            ec_accounts::get_fide_player(http.as_ref(), &agent, &request_query, &CancelToken::new())
                .await
        });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            this.update(cx, |view, cx| {
                let state = view.player_card_state_mut(source);
                if state.fide_generation != generation
                    || state.fide_query.as_deref() != Some(query.as_str())
                {
                    return;
                }
                state.fide_match = match result {
                    Ok(player) if is_matching_fide_player(&query, &player) => {
                        Some(FideSummary::from_player(&player))
                    }
                    _ => None,
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn player_card_panel(
        &self,
        source: PlayerCardSource,
        data: PlayerCardData,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let state = self.player_card_state(source);
        let prefix = source.prefix();
        let mut panel = div()
            .id(format!("{prefix}-card"))
            .debug_selector({
                let debug = format!("{prefix}-card");
                move || debug.clone()
            })
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_hidden();

        // FIDE header.
        let fide = state.fide_match.as_ref();
        let header = div()
            .flex()
            .items_center()
            .gap(px(12.))
            .p(px(12.))
            .border_b_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .flex_none()
                    .size(px(52.))
                    .rounded(px(theme::RADIUS_SM))
                    .bg(theme::surface_hover())
                    .child(icon("user", 26., theme::dimmed())),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .min_w_0()
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child(data.name.to_string()),
                            )
                            .when_some(
                                fide.and_then(|summary| summary.title.clone()),
                                |d, title| {
                                    d.child(
                                        div()
                                            .px(px(6.))
                                            .py(px(1.))
                                            .rounded(px(theme::RADIUS_SM))
                                            .border_1()
                                            .border_color(theme::border())
                                            .bg(theme::surface())
                                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                            .text_color(theme::text())
                                            .child(title),
                                    )
                                },
                            ),
                    )
                    .when_some(
                        fide.and_then(|summary| summary.federation.clone()),
                        |d, federation| {
                            d.child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::dimmed())
                                    .child(format!("{} · {federation}", t("Federation"))),
                            )
                        },
                    )
                    .when_some(fide.and_then(|summary| summary.year), |d, year| {
                        d.child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t("Born {year}").replace("{year}", &year.to_string())),
                        )
                    }),
            )
            .child(
                icon_button(
                    format!("{prefix}-fide-info"),
                    "info-circle",
                    "FIDE info",
                    false,
                    28.,
                )
                .debug_selector({
                    let debug = format!("{prefix}-fide-info");
                    move || debug.clone()
                })
                .on_click(cx.listener({
                    let name = data.name.to_string();
                    move |view, _, _, cx| {
                        view.player_card_open_fide_info(source, &name, cx);
                    }
                })),
            );
        panel = panel.child(header);

        // Tabs.
        let mut tabs = div()
            .flex()
            .flex_wrap()
            .content_start()
            .items_center()
            .gap(px(2.))
            .px(px(8.))
            .border_b_1()
            .border_color(theme::border());
        for tab in [PlayerTab::Overview, PlayerTab::Ratings, PlayerTab::Openings] {
            let active = state.tab == tab;
            let debug = format!("{prefix}-tab-{}", tab.key());
            let id = format!("{prefix}-tab-{}", tab.key());
            tabs = tabs.child(
                div()
                    .id(id)
                    .debug_selector({
                        let debug = debug.clone();
                        move || debug.clone()
                    })
                    .role(Role::Tab)
                    .aria_label(t(tab.label()))
                    .aria_selected(active)
                    .tab_index(0)
                    .focus(|style| style.border_color(theme::focus_ring()))
                    .px(px(12.))
                    .py(px(7.))
                    .border_b_2()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border().opacity(0.0)
                    })
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .font_weight(theme::WEIGHT_MEDIUM)
                    .text_color(if active {
                        theme::text_bright()
                    } else {
                        theme::dimmed()
                    })
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::surface_hover()))
                    .child(t(tab.label()))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.player_card_set_tab(source, tab, cx);
                    })),
            );
        }
        panel = panel.child(tabs);

        let content = match state.tab {
            PlayerTab::Overview => self.player_card_overview(source, &data, cx),
            PlayerTab::Ratings => self.player_card_ratings(source, &data, cx),
            PlayerTab::Openings => self.player_card_openings(source, &data, cx),
        };
        panel.child(
            div()
                .id(format!("{prefix}-content"))
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_y_scroll()
                .p(px(theme::SPACE_MD))
                .gap(px(12.))
                .child(content),
        )
    }

    fn player_card_selectors(
        &self,
        source: PlayerCardSource,
        data: &PlayerCardData,
        cx: &mut Context<Self>,
    ) -> Div {
        if data.is_database {
            return div();
        }
        let state = self.player_card_state(source);
        let prefix = source.prefix();
        let mut websites: Vec<String> = data.websites.clone();
        if websites.is_empty() {
            for entry in data.sites {
                if !entry.site.is_empty() && !websites.contains(&entry.site) {
                    websites.push(entry.site.clone());
                }
            }
        }
        let mut row = div().flex().items_center().gap(px(8.)).flex_wrap();
        let mut website_options = vec!["All websites".to_string()];
        website_options.extend(websites);
        for (index, website) in website_options.iter().enumerate() {
            let active = state.website == *website;
            let label = if website == "All websites" {
                t("All websites").to_string()
            } else {
                website.clone()
            };
            let debug = format!("{prefix}-website-{index}");
            let value = website.clone();
            row = row.child(
                div()
                    .id(format!("{prefix}-website-{index}"))
                    .debug_selector({
                        let debug = debug.clone();
                        move || debug.clone()
                    })
                    .role(Role::Button)
                    .aria_label(label.clone())
                    .aria_selected(active)
                    .tab_index(0)
                    .px(px(8.))
                    .py(px(4.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border()
                    })
                    .bg(if active {
                        theme::primary_light()
                    } else {
                        theme::surface()
                    })
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(if active {
                        theme::primary_light_text()
                    } else {
                        theme::text()
                    })
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::surface_hover()))
                    .child(label)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.player_card_set_website(source, value.clone(), cx);
                    })),
            );
        }
        if state.website != "All websites" {
            let mut accounts: Vec<String> = Vec::new();
            for entry in data.sites {
                if entry.site.eq_ignore_ascii_case(&state.website)
                    && !entry.player.is_empty()
                    && !accounts.contains(&entry.player)
                {
                    accounts.push(entry.player.clone());
                }
            }
            if accounts.len() > 1 {
                let mut account_options = vec!["All accounts".to_string()];
                account_options.extend(accounts);
                for (index, account) in account_options.iter().enumerate() {
                    let active = state.account == *account;
                    let label = if account == "All accounts" {
                        t("All accounts").to_string()
                    } else {
                        account.clone()
                    };
                    let debug = format!("{prefix}-account-{index}");
                    let value = account.clone();
                    row = row.child(
                        div()
                            .id(format!("{prefix}-account-{index}"))
                            .debug_selector({
                                let debug = debug.clone();
                                move || debug.clone()
                            })
                            .role(Role::Button)
                            .aria_label(label.clone())
                            .aria_selected(active)
                            .tab_index(0)
                            .px(px(8.))
                            .py(px(4.))
                            .rounded(px(theme::RADIUS_SM))
                            .border_1()
                            .border_color(if active {
                                theme::primary()
                            } else {
                                theme::border()
                            })
                            .bg(if active {
                                theme::primary_light()
                            } else {
                                theme::surface()
                            })
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(if active {
                                theme::primary_light_text()
                            } else {
                                theme::text()
                            })
                            .cursor_pointer()
                            .hover(|style| style.bg(theme::surface_hover()))
                            .child(label)
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.player_card_set_account(source, value.clone(), cx);
                            })),
                    );
                }
            }
        }
        row
    }

    fn player_card_time_controls(
        &self,
        source: PlayerCardSource,
        overview: bool,
        current: &str,
        cx: &mut Context<Self>,
    ) -> Div {
        let prefix = source.prefix();
        let kind = if overview {
            "overview-tc"
        } else {
            "ratings-tc"
        };
        let mut controls = div().flex().items_center().gap(px(4.)).flex_wrap();
        for key in [
            "any",
            "ultra_bullet",
            "bullet",
            "blitz",
            "rapid",
            "classical",
            "daily",
            "correspondence",
        ] {
            let active = current == key;
            let label = if key == "any" {
                t("All")
            } else {
                t(time_control_label(key))
            };
            let debug = format!("{prefix}-{kind}-{key}");
            let value = key.to_string();
            controls = controls.child(
                div()
                    .id(format!("{prefix}-{kind}-{key}"))
                    .debug_selector({
                        let debug = debug.clone();
                        move || debug.clone()
                    })
                    .role(Role::Button)
                    .aria_label(label)
                    .aria_selected(active)
                    .tab_index(0)
                    .px(px(7.))
                    .py(px(3.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border()
                    })
                    .bg(if active {
                        theme::primary()
                    } else {
                        theme::surface()
                    })
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(if active {
                        theme::text_bright()
                    } else {
                        theme::text()
                    })
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::surface_hover()))
                    .child(label)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.player_card_set_time_control(source, overview, value.clone(), cx);
                    })),
            );
        }
        div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(t("Time control")),
            )
            .child(controls)
    }

    fn player_card_overview(
        &self,
        source: PlayerCardSource,
        data: &PlayerCardData,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = self.player_card_state(source);
        let prefix = source.prefix();
        let games = filtered_games(
            data.sites,
            &state.website,
            &state.account,
            &state.overview_time_control,
        );
        let total = games.len();
        let won = games
            .iter()
            .filter(|(_, game)| game.result == GameOutcome::Won)
            .count();
        let drawn = games
            .iter()
            .filter(|(_, game)| game.result == GameOutcome::Drawn)
            .count();
        let lost = games
            .iter()
            .filter(|(_, game)| game.result == GameOutcome::Lost)
            .count();
        let mut panel = div().flex().flex_col().gap(px(12.));
        if !data.is_database {
            panel = panel.child(self.player_card_selectors(source, data, cx));
        }
        panel = panel.child(
            div()
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .font_weight(theme::WEIGHT_MEDIUM)
                                .text_color(theme::text_bright())
                                .child(format!(
                                    "{} {}",
                                    format_count(total),
                                    if total == 1 { t("game") } else { t("games") }
                                )),
                        ),
                )
                .child(self.player_card_time_controls(
                    source,
                    true,
                    &state.overview_time_control,
                    cx,
                )),
        );
        if total == 0 {
            panel = panel.child(
                div()
                    .py(px(24.))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("No games for this time control.")),
            );
            return panel;
        }
        let bar = div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .text_size(px(theme::scaled_font(11.)))
                    .text_color(theme::dimmed())
                    .child(t("Results")),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .w_full()
                    .h(px(12.))
                    .rounded_full()
                    .bg(theme::surface_hover())
                    .overflow_hidden()
                    .when(won > 0, |row| {
                        row.child(
                            div()
                                .h_full()
                                .w(relative(won as f32 / total as f32))
                                .bg(theme::success()),
                        )
                    })
                    .when(drawn > 0, |row| {
                        row.child(
                            div()
                                .h_full()
                                .w(relative(drawn as f32 / total as f32))
                                .bg(theme::dimmed()),
                        )
                    })
                    .when(lost > 0, |row| {
                        row.child(
                            div()
                                .h_full()
                                .w(relative(lost as f32 / total as f32))
                                .bg(theme::danger()),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .flex_wrap()
                    .children(
                        [
                            ("Wins", won, theme::success()),
                            ("Draws", drawn, theme::dimmed()),
                            ("Losses", lost, theme::danger()),
                        ]
                        .into_iter()
                        .map(|(label, count, color)| {
                            div()
                                .flex()
                                .items_center()
                                .gap(px(4.))
                                .child(div().size(px(8.)).rounded_full().bg(color))
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .text_color(theme::dimmed())
                                        .child(t(label)),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .font_weight(theme::WEIGHT_MEDIUM)
                                        .text_color(theme::text_bright())
                                        .child(format_count(count)),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .text_color(theme::dimmed())
                                        .child(format!(
                                            "{:.0}%",
                                            count as f32 / total as f32 * 100.0
                                        )),
                                )
                        }),
                    ),
            );
        panel = panel.child(bar);

        // Activity chart with year filter.
        let months = activity_by_month(&games);
        let years: Vec<String> = {
            let mut years: Vec<String> = months
                .iter()
                .filter_map(|row| row.name.get(..4).map(str::to_owned))
                .collect();
            years.sort();
            years.dedup();
            years
        };
        let show_month_view = months.len() <= 36 || state.selected_year.is_some();
        let rows = activity_rows(&games, state.selected_year.as_deref());
        let max_count = rows.iter().map(|row| row.count).max().unwrap_or(1).max(1);
        let mut chart = div()
            .id(format!("{prefix}-activity-chart"))
            .flex()
            .items_end()
            .gap(px(4.))
            .h(px(150.))
            .overflow_x_scroll()
            .pt(px(6.));
        for (bar_index, row) in rows.iter().enumerate() {
            let bar_h = (row.count as f32 / max_count as f32) * 118.0;
            let won_h = bar_h * row.won as f32 / row.count.max(1) as f32;
            let draw_h = bar_h * row.draw as f32 / row.count.max(1) as f32;
            let lost_h = bar_h * row.lost as f32 / row.count.max(1) as f32;
            let label = if row.name.len() >= 7 && show_month_view {
                row.name[2..].to_string()
            } else {
                row.name.clone()
            };
            let tooltip_text = format!(
                "{}: {} {} · {}W / {}D / {}L",
                row.name,
                row.count,
                if row.count == 1 {
                    t("game")
                } else {
                    t("games")
                },
                row.won,
                row.draw,
                row.lost
            );
            chart = chart.child(
                div()
                    .id(format!("{prefix}-activity-bar-{bar_index}"))
                    .debug_selector({
                        let debug = format!("{prefix}-activity-bar-{bar_index}");
                        move || debug.clone()
                    })
                    .tooltip(tooltip_owned(tooltip_text))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(4.))
                    .w(px(34.))
                    .flex_none()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .justify_end()
                            .w(px(20.))
                            .h(px(118.))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .w_full()
                                    .h(px(bar_h.max(1.0)))
                                    .child(div().w_full().h(px(lost_h)).bg(theme::danger()))
                                    .child(div().w_full().h(px(draw_h)).bg(theme::dimmed()))
                                    .child(div().w_full().h(px(won_h)).bg(theme::success())),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(10.)))
                            .text_color(theme::dimmed())
                            .child(label),
                    ),
            );
        }
        let activity = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .pt(px(4.))
            .border_t_1()
            .border_color(theme::border())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .font_weight(theme::WEIGHT_MEDIUM)
                                    .text_color(theme::text_bright())
                                    .child(t("Activity")),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(11.)))
                                    .text_color(theme::dimmed())
                                    .child(if show_month_view {
                                        t("Games per month")
                                    } else {
                                        t("Games per year")
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.))
                            .flex_wrap()
                            .child(
                                mini_chip(
                                    format!("{prefix}-activity-year-all"),
                                    t("All years").to_string(),
                                    state.selected_year.is_none(),
                                )
                                .on_click(cx.listener(
                                    move |view, _, _, cx| {
                                        view.player_card_set_year(source, None, cx);
                                    },
                                )),
                            )
                            .children(years.iter().map(|year| {
                                let active = state.selected_year.as_deref() == Some(year.as_str());
                                let value = year.clone();
                                mini_chip(
                                    format!("{prefix}-activity-year-{year}"),
                                    year.clone(),
                                    active,
                                )
                                .on_click(cx.listener(
                                    move |view, _, _, cx| {
                                        view.player_card_set_year(source, Some(value.clone()), cx);
                                    },
                                ))
                            })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .flex_wrap()
                    .children(
                        [
                            ("Wins", theme::success()),
                            ("Draws", theme::dimmed()),
                            ("Losses", theme::danger()),
                        ]
                        .into_iter()
                        .map(|(label, color)| {
                            div()
                                .flex()
                                .items_center()
                                .gap(px(4.))
                                .child(div().size(px(8.)).rounded_full().bg(color))
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .text_color(theme::dimmed())
                                        .child(t(label)),
                                )
                        }),
                    ),
            )
            .child(chart);
        panel = panel.child(activity);
        panel
    }

    fn player_card_ratings(
        &self,
        source: PlayerCardSource,
        data: &PlayerCardData,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = self.player_card_state(source);
        let prefix = source.prefix();
        let dates = collect_rating_dates(
            data.sites,
            &state.website,
            &state.account,
            &state.ratings_time_control,
        );
        let now = today_days();
        let (start, end) = rating_date_bounds(state.date_range, &dates, now);
        let games = filter_rating_games(
            data.sites,
            &state.website,
            &state.account,
            &state.ratings_time_control,
            start,
            end,
        );
        let series = build_rating_series(&games);
        let summary = summarize_ratings(&series);
        let domain = player_elo_domain(&series);
        let mut panel = div().flex().flex_col().gap(px(12.));
        if !data.is_database {
            panel = panel.child(self.player_card_selectors(source, data, cx));
        }
        panel = panel.child(self.player_card_time_controls(
            source,
            false,
            &state.ratings_time_control,
            cx,
        ));

        let mut range_row = div().flex().items_center().gap(px(4.)).flex_wrap();
        for range in RatingDateRange::ALL {
            let active = state.date_range == range;
            let debug = format!("{prefix}-date-{}", range.key());
            range_row = range_row.child(
                div()
                    .id(format!("{prefix}-date-{}", range.key()))
                    .debug_selector({
                        let debug = debug.clone();
                        move || debug.clone()
                    })
                    .role(Role::Button)
                    .aria_label(range.label())
                    .aria_selected(active)
                    .tab_index(0)
                    .px(px(8.))
                    .py(px(3.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border()
                    })
                    .bg(if active {
                        theme::primary_light()
                    } else {
                        theme::surface()
                    })
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(if active {
                        theme::primary_light_text()
                    } else {
                        theme::text()
                    })
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::surface_hover()))
                    .child(range.label())
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.player_card_set_date_range(source, range, cx);
                    })),
            );
        }
        if let (Some(first), Some(last)) = (summary.first, summary.last) {
            range_row = range_row.child(
                div()
                    .ml_auto()
                    .text_size(px(theme::scaled_font(11.)))
                    .text_color(theme::dimmed())
                    .child(format!(
                        "{} – {}",
                        format_days(first.day),
                        format_days(last.day)
                    )),
            );
        }
        panel = panel.child(range_row);
        if series.is_empty() {
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .py(px(48.))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("No games with ratings in this period.")),
            );
            return panel;
        }
        let domain_min = domain.map(|value| value.0).unwrap_or(0);
        let domain_max = domain.map(|value| value.1).unwrap_or(domain_min + 50);
        let span = (domain_max - domain_min).max(50);
        let stride = (series.len() as f32 / 120.0).ceil().max(1.0) as usize;
        let sampled: Vec<RatingPoint> = series.iter().step_by(stride).copied().collect();
        let mut chart = div()
            .flex()
            .items_end()
            .gap(px(1.))
            .flex_1()
            .min_w_0()
            .h(px(130.))
            .px(px(4.))
            .pt(px(6.));
        for point in &sampled {
            let fraction = ((point.elo - domain_min) as f32 / span as f32).clamp(0.02, 1.0);
            chart = chart.child(
                div()
                    .flex()
                    .flex_col()
                    .justify_end()
                    .flex_1()
                    .min_w(px(1.))
                    .h_full()
                    .child(
                        div()
                            .w_full()
                            .h(relative(fraction))
                            .rounded_t(px(2.))
                            .bg(theme::primary_5().opacity(0.85)),
                    ),
            );
        }
        let chart_card = div()
            .flex()
            .items_end()
            .gap(px(6.))
            .p(px(8.))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface_deep())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .justify_between()
                    .h(px(136.))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(10.)))
                            .text_color(theme::dimmed())
                            .child(format!("{domain_max}")),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(10.)))
                            .text_color(theme::dimmed())
                            .child(format!("{domain_min}")),
                    ),
            )
            .child(chart);
        let change_text = format!(
            "{}{}",
            if summary.change >= 0 { "+" } else { "" },
            summary.change
        );
        let last_label = summary
            .last
            .map(|point| point.elo.to_string())
            .unwrap_or_else(|| "—".into());
        panel = panel.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(10.))
                .flex_wrap()
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .text_color(theme::text_bright())
                        .child(t("Rating history")),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.))
                        .child(metric_label(t("Latest"), last_label))
                        .child(metric_label(t("Highest"), summary.peak.to_string()))
                        .child(metric_label(t("Change"), change_text)),
                ),
        );
        panel = panel.child(chart_card);
        let dates_count = chart_series_with_gaps(&series)
            .into_iter()
            .flatten()
            .count();
        panel = panel.child(
            div()
                .text_size(px(theme::scaled_font(11.)))
                .text_color(theme::dimmed())
                .child(format!(
                    "{} · {} {}",
                    t("Ratings from games").replace("{count}", &dates_count.to_string()),
                    format_count(dates_count),
                    t("dates")
                )),
        );
        panel
    }

    fn player_card_openings(
        &self,
        source: PlayerCardSource,
        data: &PlayerCardData,
        cx: &mut Context<Self>,
    ) -> Div {
        let state = self.player_card_state(source);
        let prefix = source.prefix();
        let mut panel = div()
            .flex()
            .flex_col()
            .items_center()
            .gap(px(12.))
            .py(px(24.))
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_LG)))
                    .font_weight(theme::WEIGHT_SEMIBOLD)
                    .text_color(theme::text_bright())
                    .child(t("Explore openings")),
            )
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .text_align(gpui::TextAlign::Center)
                    .child(t(
                        "Check this player's opening moves in the analysis board.",
                    )),
            );
        let mut segments = Vec::new();
        for (white, label, key) in [(true, "As White", "white"), (false, "As Black", "black")] {
            segments.push(
                segment(
                    format!("{prefix}-openings-color-{key}"),
                    t(label),
                    state.opening_white == white,
                )
                .debug_selector({
                    let debug = format!("{prefix}-openings-color-{key}");
                    move || debug.clone()
                })
                .flex_1()
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.player_card_set_opening_color(source, white, cx);
                })),
            );
        }
        panel = panel.child(segment_group(segments).w_full().max_w(px(320.)).h(px(34.)));
        let name = data.name.to_string();
        let file = data.opening_file.clone();
        let opening_white = state.opening_white;
        panel = panel.child(
            primary_button(
                "player-open-in-analysis",
                "Open in analysis",
                "Open in analysis",
            )
            .debug_selector({
                let debug = format!("{prefix}-open-in-analysis");
                move || debug.clone()
            })
            .w_full()
            .max_w(px(320.))
            .on_click(cx.listener(move |view, _, window, cx| {
                view.focus.focus(window, cx);
                view.database_open_player_openings(name.clone(), opening_white, file.clone(), cx);
            })),
        );
        panel
    }
}

fn format_count(count: usize) -> String {
    let digits = count.to_string();
    let mut out = String::new();
    for (index, ch) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn mini_chip(debug: String, label: String, active: bool) -> Stateful<Div> {
    let id = debug.clone();
    div()
        .id(id)
        .debug_selector(move || debug.clone())
        .role(Role::Button)
        .aria_label(label.clone())
        .aria_selected(active)
        .tab_index(0)
        .px(px(7.))
        .py(px(3.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(if active {
            theme::primary()
        } else {
            theme::border()
        })
        .bg(if active {
            theme::primary_light()
        } else {
            theme::surface()
        })
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(if active {
            theme::primary_light_text()
        } else {
            theme::text()
        })
        .cursor_pointer()
        .hover(|style| style.bg(theme::surface_hover()))
        .child(label)
}

fn metric_label(label: &str, value: String) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(4.))
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(label.to_string()),
        )
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .font_weight(theme::WEIGHT_SEMIBOLD)
                .text_color(theme::text_bright())
                .child(value),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ec_db::StatsData;

    fn game(date: &str, elo: i32, result: GameOutcome, tc: &str) -> StatsData {
        StatsData {
            date: date.into(),
            is_player_white: true,
            player_elo: elo,
            result,
            time_control: tc.into(),
        }
    }

    fn sites() -> Vec<SiteStatsData> {
        vec![
            SiteStatsData {
                site: "Lichess".into(),
                player: "alice".into(),
                data: vec![
                    game("2024-01-01", 1500, GameOutcome::Won, "180+2"),
                    game("2024-01-01", 1520, GameOutcome::Drawn, "180+2"),
                    game("2024-02-01", 1510, GameOutcome::Lost, "60+0"),
                    game("2024-04-01", 0, GameOutcome::Won, "60+0"),
                ],
            },
            SiteStatsData {
                site: "Chess.com".into(),
                player: "alice_cc".into(),
                data: vec![game("2024-03-01", 1600, GameOutcome::Won, "600+5")],
            },
        ]
    }

    #[test]
    fn fide_name_matching_normalizes_case_whitespace_and_ids() {
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("id".to_string(), serde_json::json!("12345"));
        let player = FidePlayer {
            name: "Carlsen, Magnus".into(),
            extra,
        };
        assert!(is_matching_fide_player("  carlsen,   magnus ", &player));
        assert!(is_matching_fide_player("12345", &player));
        assert!(!is_matching_fide_player("123", &player));
        assert!(!is_matching_fide_player("Magnus", &player));
    }

    #[test]
    fn filtering_respects_site_account_and_time_control() {
        let info = sites();
        let all = filtered_games(&info, "All websites", "All accounts", "any");
        assert_eq!(all.len(), 5);
        let lichess = filtered_games(&info, "Lichess", "All accounts", "any");
        assert_eq!(lichess.len(), 4);
        let account = filtered_games(&info, "Lichess", "alice", "any");
        assert_eq!(account.len(), 4);
        let rapid = filtered_games(&info, "All websites", "All accounts", "rapid");
        // 180+2 lichess = blitz (180+80=260 < 480), 60+0 bullet, 600+5 rapid.
        assert_eq!(rapid.len(), 1);
        let blitz = filtered_games(&info, "Lichess", "All accounts", "blitz");
        assert_eq!(blitz.len(), 2);
        let bullet = filtered_games(&info, "Lichess", "All accounts", "bullet");
        assert_eq!(bullet.len(), 2);
        assert_eq!(get_time_control("Chess.com", "180+2"), "blitz");
        assert_eq!(get_time_control("Lichess", "1/2"), "daily");
        assert_eq!(get_time_control("Lichess", "-"), "correspondence");
    }

    #[test]
    fn rating_series_bounds_gaps_and_summary() {
        let info = sites();
        let dates = collect_rating_dates(&info, "All websites", "All accounts", "any");
        assert_eq!(dates.len(), 3);
        let (all_start, all_end) = rating_date_bounds(RatingDateRange::AllTime, &dates, 100);
        assert_eq!((all_start, all_end), (dates[0], dates[dates.len() - 1]));
        let (week_start, week_end) = rating_date_bounds(RatingDateRange::Days7, &dates, 100);
        assert_eq!((week_start, week_end), (93, 100));
        let (empty_start, empty_end) = rating_date_bounds(RatingDateRange::AllTime, &[], 100);
        assert!(empty_start > empty_end);

        let filtered = filter_rating_games(
            &info,
            "All websites",
            "All accounts",
            "any",
            all_start,
            all_end,
        );
        // The zero-Elo game is ignored by the rating series (two games on the
        // first date collapse to the highest Elo).
        assert_eq!(filtered.len(), 4);
        let series = build_rating_series(&filtered);
        assert_eq!(
            series,
            vec![
                RatingPoint {
                    day: dates[0],
                    elo: 1520
                },
                RatingPoint {
                    day: dates[1],
                    elo: 1510
                },
                RatingPoint {
                    day: dates[2],
                    elo: 1600
                },
            ]
        );
        let summary = summarize_ratings(&series);
        assert_eq!(summary.first, Some(series[0]));
        assert_eq!(summary.last, Some(series[2]));
        assert_eq!(summary.peak, 1600);
        assert_eq!(summary.change, 80);
        assert_eq!(player_elo_domain(&series), Some((1500, 1600)));
        assert!(player_elo_domain(&[]).is_none());

        let gapped = vec![
            RatingPoint { day: 0, elo: 1500 },
            RatingPoint {
                day: 200,
                elo: 1550,
            },
        ];
        let gaps = chart_series_with_gaps(&gapped);
        assert_eq!(gaps.len(), 3);
        assert!(gaps[1].is_none());
        assert_eq!(gaps[2], Some(gapped[1]));
        assert_eq!(chart_series_with_gaps(&gapped[..1]).len(), 1);
    }

    #[test]
    fn activity_groups_months_merges_years_and_filters() {
        let info = sites();
        let games = filtered_games(&info, "All websites", "All accounts", "any");
        let months = activity_by_month(&games);
        assert_eq!(months.len(), 4);
        assert_eq!(months[0].name, "2024-01");
        assert_eq!(months[0].count, 2);
        assert_eq!(months[0].won, 1);
        assert_eq!(months[0].draw, 1);
        assert_eq!(months[1].name, "2024-02");
        assert_eq!(months[1].lost, 1);

        let merged = merge_activity_years(&months);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].name, "2024");
        assert_eq!(merged[0].count, 5);

        let filtered: Vec<ActivityRow> = months
            .iter()
            .filter(|row| row.name.starts_with("2024-02"))
            .cloned()
            .collect();
        assert_eq!(filtered.len(), 1);
        assert_eq!(activity_rows(&games, Some("2024-02")).len(), 1);
        assert_eq!(activity_rows(&games, None).len(), 4);
    }
}

//! Release update check (`Check for updates`).
//!
//! The check runs only after an explicit user action, respects Settings →
//! Privacy → Network access, compares semver with the app version and only
//! opens the release page in the browser. It never downloads or installs an
//! update.
//!
//! Channels (see `docs/gpui/packaging.md`, "Preview profile and identifier
//! switch-over"): while Tauri is the default, the preview must not use the
//! Tauri update feed — a newer Tauri release is not an update for the preview.
//! [`UpdateChannel::Preview`] therefore looks for published `gpui-v*` GitHub
//! releases (the tags `.github/workflows/gpui-release.yml` builds) and
//! compares them with this crate's version. [`UpdateChannel::Stable`] reads
//! the Tauri updater endpoint from `src-tauri/tauri.conf.json` and is meant
//! for the final default switch.

use crate::Workspace;
use crate::i18n::text as t;
use crate::theme;
use crate::ui::{activate_with_key, button, card, icon_button, primary_button};
use ec_accounts::{CancelToken, HttpClient, HttpRequest, NetworkClient, NetworkPolicy};
use gpui::{Context, MouseButton, Stateful, Window, div, prelude::*, px};
use serde_json::Value;
use std::cmp::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdateChannel {
    /// Published `gpui-v*` GitHub releases (preview builds).
    Preview,
    /// The Tauri updater feed (only after the default switch; exercised by
    /// tests until `CHANNEL` flips).
    #[cfg_attr(not(test), allow(dead_code))]
    Stable,
}

/// Channel used by this build. Flip to `Stable` only at the default switch.
pub(crate) const CHANNEL: UpdateChannel = UpdateChannel::Preview;
/// Tauri updater endpoint (`src-tauri/tauri.conf.json`).
pub(crate) const UPDATE_ENDPOINT: &str = "https://www.encroissant.org/updates";
/// GitHub releases API listing (newest first) for the preview channel.
pub(crate) const PREVIEW_RELEASES_ENDPOINT: &str =
    "https://api.github.com/repos/franciscoBSalgueiro/en-croissant/releases?per_page=30";
/// Tag prefix of preview releases (`gpui-release.yml` runs on `gpui-v*`).
pub(crate) const PREVIEW_TAG_PREFIX: &str = "gpui-v";
pub(crate) const RELEASES_BASE_URL: &str =
    "https://github.com/franciscoBSalgueiro/en-croissant/releases";
/// Version of this build (`apps/ec-gpui/Cargo.toml`; CI checks that
/// `Packager.toml` matches it).
pub(crate) const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UpdateOutcome {
    UpToDate {
        current: String,
    },
    Available {
        version: String,
        release_url: String,
    },
    /// The preview channel has no published release yet.
    NoRelease,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedVersion {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Option<Vec<String>>,
}

fn parse_version(raw: &str) -> Option<ParsedVersion> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let without_build = trimmed.split('+').next()?;
    let (core, prerelease) = match without_build.split_once('-') {
        Some((core, pre)) if !pre.is_empty() => (core, Some(pre)),
        Some((_, _)) => return None,
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let prerelease = prerelease.map(|pre| {
        pre.split('.')
            .map(|part| part.to_string())
            .collect::<Vec<_>>()
    });
    if prerelease
        .as_ref()
        .is_some_and(|parts| parts.iter().any(|part| part.is_empty()))
    {
        return None;
    }
    Some(ParsedVersion {
        major,
        minor,
        patch,
        prerelease,
    })
}

fn compare_prerelease(a: &[String], b: &[String]) -> Ordering {
    for (left, right) in a.iter().zip(b.iter()) {
        let left_num = left.parse::<u64>();
        let right_num = right.parse::<u64>();
        let order = match (left_num, right_num) {
            (Ok(l), Ok(r)) => l.cmp(&r),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => left.cmp(right),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    a.len().cmp(&b.len())
}

fn compare_versions(candidate: &str, current: &str) -> Option<Ordering> {
    let candidate = parse_version(candidate)?;
    let current = parse_version(current)?;
    let core = (
        candidate.major.cmp(&current.major),
        candidate.minor.cmp(&current.minor),
        candidate.patch.cmp(&current.patch),
    );
    if core.0 != Ordering::Equal {
        return Some(core.0);
    }
    if core.1 != Ordering::Equal {
        return Some(core.1);
    }
    if core.2 != Ordering::Equal {
        return Some(core.2);
    }
    Some(match (&candidate.prerelease, &current.prerelease) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => compare_prerelease(a, b),
    })
}

fn release_page_url(version: &str) -> String {
    let version = version.trim().trim_start_matches(['v', 'V']);
    format!("{RELEASES_BASE_URL}/tag/v{version}")
}

fn extract_release(body: &[u8]) -> Result<(String, String), String> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|error| format!("invalid release response: {error}"))?;
    let entries = match &value {
        Value::Array(items) => items.as_slice(),
        _ => std::slice::from_ref(&value),
    };
    let entry = entries
        .iter()
        .find(|item| {
            item.get("version").and_then(Value::as_str).is_some()
                || item.get("tag_name").and_then(Value::as_str).is_some()
        })
        .ok_or_else(|| "release response did not contain a version".to_string())?;
    let (raw_version, explicit_url) =
        if let Some(version) = entry.get("version").and_then(Value::as_str) {
            (
                version,
                entry
                    .get("html_url")
                    .and_then(Value::as_str)
                    .or_else(|| entry.get("release_url").and_then(Value::as_str)),
            )
        } else {
            let tag = entry
                .get("tag_name")
                .and_then(Value::as_str)
                .ok_or_else(|| "release response did not contain a tag".to_string())?;
            (tag, entry.get("html_url").and_then(Value::as_str))
        };
    let version = raw_version.trim().trim_start_matches(['v', 'V']);
    if parse_version(version).is_none() {
        return Err(format!("invalid release version `{raw_version}`"));
    }
    let url = explicit_url
        .filter(|url| url.starts_with("https://") || url.starts_with("http://"))
        .map(str::to_string)
        .unwrap_or_else(|| release_page_url(version));
    Ok((version.to_string(), url))
}

/// Newest published (non-draft) `gpui-v*` release in a GitHub releases list.
fn extract_preview_release(body: &[u8]) -> Result<Option<(String, String)>, String> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|error| format!("invalid release response: {error}"))?;
    let Value::Array(items) = value else {
        return Err("release response was not a list".to_string());
    };
    let mut best: Option<(String, String)> = None;
    for item in &items {
        if item.get("draft").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        let Some(tag) = item.get("tag_name").and_then(Value::as_str) else {
            continue;
        };
        let Some(version) = tag.strip_prefix(PREVIEW_TAG_PREFIX) else {
            continue;
        };
        if parse_version(version).is_none() {
            continue;
        }
        let newer = match &best {
            Some((current, _)) => compare_versions(version, current) == Some(Ordering::Greater),
            None => true,
        };
        if newer {
            let url = item
                .get("html_url")
                .and_then(Value::as_str)
                .filter(|url| url.starts_with("https://"))
                .map(str::to_string)
                .unwrap_or_else(|| format!("{RELEASES_BASE_URL}/tag/{tag}"));
            best = Some((version.to_string(), url));
        }
    }
    Ok(best)
}

fn outcome_for(
    current: &str,
    version: String,
    release_url: String,
) -> Result<UpdateOutcome, String> {
    match compare_versions(&version, current) {
        Some(Ordering::Greater) => Ok(UpdateOutcome::Available {
            version,
            release_url,
        }),
        Some(_) => Ok(UpdateOutcome::UpToDate {
            current: current.to_string(),
        }),
        None => Err(format!("invalid app or release version `{version}`")),
    }
}

pub(crate) async fn fetch_update(
    http: &dyn HttpClient,
    cancel: CancelToken,
    current: &str,
) -> Result<UpdateOutcome, String> {
    fetch_update_on(CHANNEL, http, cancel, current).await
}

pub(crate) async fn fetch_update_on(
    channel: UpdateChannel,
    http: &dyn HttpClient,
    cancel: CancelToken,
    current: &str,
) -> Result<UpdateOutcome, String> {
    let (endpoint, accept) = match channel {
        UpdateChannel::Preview => (PREVIEW_RELEASES_ENDPOINT, "application/vnd.github+json"),
        UpdateChannel::Stable => (UPDATE_ENDPOINT, "application/json"),
    };
    let request = HttpRequest::get(endpoint)
        .header("Accept", accept)
        .header("User-Agent", ec_accounts::api_user_agent(Some(current)));
    let response = http
        .send(request, &cancel)
        .await
        .map_err(|error| error.to_string())?;
    if !(200..300).contains(&response.status) {
        return Err(format!("HTTP {}", response.status));
    }
    let release = match channel {
        UpdateChannel::Preview => extract_preview_release(&response.body)?,
        UpdateChannel::Stable => Some(extract_release(&response.body)?),
    };
    match release {
        Some((version, url)) => outcome_for(current, version, url),
        None => Ok(UpdateOutcome::NoRelease),
    }
}

pub(crate) struct UpdatesState {
    runtime: tokio::runtime::Runtime,
    client: Arc<dyn HttpClient>,
    pub(crate) open: bool,
    pub(crate) checking: bool,
    pub(crate) outcome: Option<UpdateOutcome>,
    pub(crate) error: Option<String>,
    /// The check was skipped because network access is off (an explanation,
    /// not a failure).
    pub(crate) offline: bool,
    task: Option<gpui::Task<()>>,
}

impl UpdatesState {
    pub(crate) fn new() -> Self {
        #[cfg(test)]
        {
            Self::with_http(Arc::new(OfflineHttpClient), NetworkPolicy::none())
        }
        #[cfg(not(test))]
        {
            Self::with_http(
                Arc::new(ec_accounts::ReqwestHttpClient::new()),
                NetworkPolicy::default(),
            )
        }
    }

    pub(crate) fn with_http(http: Arc<dyn HttpClient>, policy: NetworkPolicy) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("ec-updates")
            .enable_all()
            .build()
            .expect("failed to create updates runtime");
        let client: Arc<dyn HttpClient> = Arc::new(NetworkClient::with_policy(http, policy));
        Self {
            runtime,
            client,
            open: false,
            checking: false,
            outcome: None,
            error: None,
            offline: false,
            task: None,
        }
    }
}

#[cfg(test)]
struct OfflineHttpClient;

#[cfg(test)]
#[async_trait::async_trait]
impl HttpClient for OfflineHttpClient {
    async fn send(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<ec_accounts::HttpResponse, ec_accounts::HttpError> {
        if cancel.is_cancelled() {
            return Err(ec_accounts::HttpError::Cancelled);
        }
        Err(ec_accounts::HttpError::Transport(format!(
            "network disabled in tests: {}",
            request.url
        )))
    }

    async fn stream(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<ec_accounts::HttpStream, ec_accounts::HttpError> {
        self.send(request, cancel).await?;
        unreachable!()
    }
}

#[cfg(test)]
impl Workspace {
    pub(crate) fn set_update_test_backend(
        &mut self,
        http: Arc<dyn HttpClient>,
        policy: NetworkPolicy,
    ) {
        self.updates = UpdatesState::with_http(http, policy);
    }
}

impl Workspace {
    pub(crate) fn check_for_updates(&mut self, cx: &mut Context<Self>) {
        if self.updates.checking {
            return;
        }
        self.updates.open = true;
        self.updates.outcome = None;
        self.updates.error = None;
        self.updates.offline = false;
        if !self.preferences.network_enabled {
            self.updates.offline = true;
            self.updates.error = Some(t("Network access is disabled in Settings.").to_string());
            cx.notify();
            return;
        }
        self.updates.checking = true;
        let slot: Arc<Mutex<Option<Result<UpdateOutcome, String>>>> = Arc::new(Mutex::new(None));
        let task_slot = Arc::clone(&slot);
        let client = Arc::clone(&self.updates.client);
        self.updates.runtime.spawn(async move {
            let cancel = CancelToken::new();
            let result = fetch_update(client.as_ref(), cancel, APP_VERSION).await;
            if let Ok(mut slot) = task_slot.lock() {
                *slot = Some(result);
            }
        });
        let executor = cx.background_executor().clone();
        self.updates.task = Some(cx.spawn(async move |this, cx| {
            loop {
                let value = slot.lock().ok().and_then(|mut slot| slot.take());
                if let Some(result) = value {
                    this.update(cx, |view, cx| {
                        view.updates.checking = false;
                        match result {
                            Ok(outcome) => view.updates.outcome = Some(outcome),
                            Err(error) => view.updates.error = Some(error),
                        }
                        cx.notify();
                    })
                    .ok();
                    return;
                }
                executor.timer(Duration::from_millis(10)).await;
                if this.update(cx, |_, _| ()).is_err() {
                    return;
                }
            }
        }));
        cx.notify();
    }

    pub(crate) fn request_update_check(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.remember_dialog_opener(window, cx);
        self.check_for_updates(cx);
        self.focus_dialog_control(window, cx);
    }

    pub(crate) fn close_update_dialog(&mut self, cx: &mut Context<Self>) {
        self.updates.open = false;
        self.updates.task = None;
        cx.notify();
    }

    pub(crate) fn close_update_dialog_with_focus(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.close_update_dialog(cx);
        self.restore_dialog_opener(window, cx);
    }

    pub(crate) fn update_dialog(&self, cx: &mut Context<Self>) -> Option<Stateful<gpui::Div>> {
        if !self.updates.open {
            return None;
        }
        let mut body = div().flex().flex_col().gap(px(10.));
        let mut actions = div().flex().items_center().justify_end().gap(px(8.));
        if self.updates.checking {
            body = body.child(
                div()
                    .debug_selector(|| "update-status".into())
                    .text_size(px(theme::scaled_font(theme::FONT_MD)))
                    .text_color(theme::text())
                    .child(t("Checking for updates…")),
            );
        } else if let Some(outcome) = &self.updates.outcome {
            let message = match outcome {
                UpdateOutcome::UpToDate { current } => {
                    format!("{} ({})", t("You are up to date"), current)
                }
                UpdateOutcome::Available { version, .. } => {
                    t("Version {version} available").replace("{version}", version)
                }
                UpdateOutcome::NoRelease => {
                    t("No preview release has been published yet").to_string()
                }
            };
            body = body.child(
                div()
                    .debug_selector(|| "update-status".into())
                    .text_size(px(theme::scaled_font(theme::FONT_MD)))
                    .text_color(theme::text())
                    .child(message),
            );
            if let UpdateOutcome::Available { release_url, .. } = outcome {
                let url = release_url.clone();
                let click_url = url.clone();
                let open_release = primary_button(
                    "update-open-release",
                    "Open release page",
                    "Open release page",
                )
                .debug_selector(|| "update-open-release".into())
                .track_focus(&self.dialog_focus)
                .on_click(cx.listener(move |_, _, _, cx| {
                    cx.open_url(&click_url);
                }));
                let release_url = url;
                actions = actions.child(activate_with_key(open_release, cx, move |_, _, cx| {
                    cx.open_url(&release_url);
                }));
            }
        } else if let Some(error) = &self.updates.error {
            body = body.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_MD)))
                            .text_color(if self.updates.offline {
                                theme::text()
                            } else {
                                theme::danger()
                            })
                            .child(if self.updates.offline {
                                t("Network access is off")
                            } else {
                                t("Update check failed")
                            }),
                    )
                    .child(
                        div()
                            .debug_selector(|| "update-error".into())
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(error.clone()),
                    ),
            );
        }
        let mut close = button("Close")
            .debug_selector(|| "update-close".into())
            .on_click(
                cx.listener(|view, _, window, cx| view.close_update_dialog_with_focus(window, cx)),
            );
        if !matches!(self.updates.outcome, Some(UpdateOutcome::Available { .. })) {
            close = close.track_focus(&self.dialog_focus);
        }
        let close = activate_with_key(close, cx, |view, window, cx| {
            view.close_update_dialog_with_focus(window, cx);
        });
        actions = actions.child(close);
        body = body.child(actions);
        Some(
            div()
                .id("update-dialog")
                .debug_selector(|| "update-dialog".into())
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme::dim_black())
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|view, _, window, cx| {
                        view.close_update_dialog_with_focus(window, cx);
                    }),
                )
                .child(
                    card()
                        .w(px(420.))
                        .overflow_hidden()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .p(px(theme::SPACE_MD))
                                .border_b_1()
                                .border_color(theme::border())
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                        .font_weight(theme::WEIGHT_BOLD)
                                        .text_color(theme::text_bright())
                                        .child(t("Check for updates")),
                                )
                                .child(activate_with_key(
                                    icon_button("update-x", "x", "Close", false, 26.).on_click(
                                        cx.listener(|view, _, window, cx| {
                                            view.close_update_dialog_with_focus(window, cx)
                                        }),
                                    ),
                                    cx,
                                    |view, window, cx| {
                                        view.close_update_dialog_with_focus(window, cx);
                                    },
                                )),
                        )
                        .child(div().p(px(theme::SPACE_MD)).child(body)),
                ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::test_support::{MockReply, TestHttp};
    use crate::{Page, bind_keys};
    use gpui::TestAppContext;
    use std::time::Instant;

    #[test]
    fn semver_comparison_handles_v_prefix_and_prerelease() {
        assert_eq!(
            compare_versions("v0.16.2", "0.16.1"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_versions("0.16.1", "0.16.1"), Some(Ordering::Equal));
        assert_eq!(compare_versions("0.16.0", "0.16.1"), Some(Ordering::Less));
        assert_eq!(
            compare_versions("1.0.0", "1.0.0-rc.1"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_versions("1.0.0-rc.1", "1.0.0"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_versions("1.0.0+build", "1.0.0"),
            Some(Ordering::Equal)
        );
        assert_eq!(compare_versions("1.0", "1.0.0"), None);
        assert_eq!(compare_versions("not-a-version", "1.0.0"), None);
    }

    const STABLE_VERSION: &str = "0.16.1";

    #[test]
    fn preview_channel_picks_newest_published_gpui_release() {
        let body = br#"[
            {"tag_name":"v0.17.0","draft":false,"html_url":"https://github.com/o/r/releases/tag/v0.17.0"},
            {"tag_name":"gpui-v0.3.0","draft":true,"html_url":"https://github.com/o/r/releases/tag/gpui-v0.3.0"},
            {"tag_name":"gpui-v0.2.0","draft":false,"html_url":"https://github.com/o/r/releases/tag/gpui-v0.2.0"},
            {"tag_name":"gpui-v0.2.1-beta.1","draft":false},
            {"tag_name":"gpui-vbroken","draft":false}
        ]"#;
        // Drafts, Tauri tags and malformed versions are skipped; a published
        // beta newer than the last stable preview is offered (semver order).
        let (version, url) = extract_preview_release(body).unwrap().unwrap();
        assert_eq!(version, "0.2.1-beta.1");
        assert_eq!(url, format!("{RELEASES_BASE_URL}/tag/gpui-v0.2.1-beta.1"));
        let stable_only = br#"[
            {"tag_name":"gpui-v0.1.0","draft":false},
            {"tag_name":"gpui-v0.2.0","draft":false,"html_url":"https://github.com/o/r/releases/tag/gpui-v0.2.0"}
        ]"#;
        let (version, url) = extract_preview_release(stable_only).unwrap().unwrap();
        assert_eq!(version, "0.2.0");
        assert_eq!(url, "https://github.com/o/r/releases/tag/gpui-v0.2.0");
        let only_tauri = br#"[{"tag_name":"v0.17.0","draft":false}]"#;
        assert_eq!(extract_preview_release(only_tauri).unwrap(), None);
        assert!(extract_preview_release(br#"{"tag_name":"gpui-v1.0.0"}"#).is_err());
    }

    #[test]
    fn this_build_uses_the_preview_channel_and_its_own_version() {
        assert_eq!(CHANNEL, UpdateChannel::Preview);
        assert_eq!(APP_VERSION, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn extracts_tauri_updater_and_github_release_feeds() {
        let tauri = br#"{"version":"0.17.0","notes":"Notes","pub_date":"2026-01-01T00:00:00Z","platforms":{}}"#;
        let (version, url) = extract_release(tauri).unwrap();
        assert_eq!(version, "0.17.0");
        assert_eq!(url, format!("{RELEASES_BASE_URL}/tag/v0.17.0"));
        assert_eq!(
            outcome_for(STABLE_VERSION, version, url).unwrap(),
            UpdateOutcome::Available {
                version: "0.17.0".into(),
                release_url: format!("{RELEASES_BASE_URL}/tag/v0.17.0"),
            }
        );

        let github = br#"{"tag_name":"v0.16.2","html_url":"https://github.com/franciscoBSalgueiro/en-croissant/releases/tag/v0.16.2"}"#;
        let (version, url) = extract_release(github).unwrap();
        assert_eq!(version, "0.16.2");
        assert_eq!(
            url,
            "https://github.com/franciscoBSalgueiro/en-croissant/releases/tag/v0.16.2"
        );

        let current = br#"{"version":"0.16.1"}"#;
        let (version, url) = extract_release(current).unwrap();
        assert_eq!(
            outcome_for(STABLE_VERSION, version, url).unwrap(),
            UpdateOutcome::UpToDate {
                current: "0.16.1".into()
            }
        );
    }

    #[tokio::test]
    async fn mock_http_check_fetches_configured_endpoint_and_compares_semver() {
        let http = TestHttp::new(vec![
            MockReply::json(serde_json::json!({"version": "0.16.2", "notes": "Fix"})),
            MockReply::json(serde_json::json!({"version": "0.16.1"})),
        ]);
        let available = fetch_update_on(
            UpdateChannel::Stable,
            &*http,
            CancelToken::new(),
            STABLE_VERSION,
        )
        .await
        .unwrap();
        assert_eq!(
            available,
            UpdateOutcome::Available {
                version: "0.16.2".into(),
                release_url: format!("{RELEASES_BASE_URL}/tag/v0.16.2"),
            }
        );
        let current = fetch_update_on(
            UpdateChannel::Stable,
            &*http,
            CancelToken::new(),
            STABLE_VERSION,
        )
        .await
        .unwrap();
        assert_eq!(
            current,
            UpdateOutcome::UpToDate {
                current: "0.16.1".into()
            }
        );
        let requests = http.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].url, UPDATE_ENDPOINT);
        assert_eq!(requests[0].method, ec_accounts::HttpMethod::Get);
        assert!(
            requests[0]
                .headers
                .get("User-Agent")
                .unwrap()
                .contains("EnCroissant/0.16.1")
        );
        assert_eq!(requests[1].url, UPDATE_ENDPOINT);
    }

    fn wait_until(
        cx: &mut gpui::VisualTestContext,
        workspace: &gpui::Entity<Workspace>,
        mut check: impl FnMut(&Workspace) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            cx.executor().advance_clock(Duration::from_millis(25));
            cx.run_until_parked();
            if workspace.read_with(cx, |view, _| check(view)) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for update check"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[gpui::test]
    fn update_check_dialog_reports_status_and_respects_network_setting(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let profile = tempfile::tempdir().unwrap();
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        assert_eq!(workspace.read_with(cx, |view, _| view.page), Page::Board);
        let http = TestHttp::new(vec![
            MockReply::json(serde_json::json!([])),
            MockReply::json(serde_json::json!([
                {"tag_name": format!("gpui-v{APP_VERSION}"), "draft": false}
            ])),
            MockReply::json(serde_json::json!([
                {"tag_name": "v99.0.0", "draft": false},
                {
                    "tag_name": "gpui-v99.0.0",
                    "draft": false,
                    "html_url": format!("{RELEASES_BASE_URL}/tag/gpui-v99.0.0")
                }
            ])),
        ]);
        workspace.update(cx, |view, _| {
            view.set_update_test_backend(http.clone(), NetworkPolicy::none());
        });
        assert_eq!(http.request_count(), 0);

        // Disabled network: dialog explains why and never fetches.
        workspace.update(cx, |view, cx| {
            view.preferences.network_enabled = false;
            view.check_for_updates(cx);
        });
        cx.run_until_parked();
        assert_eq!(http.request_count(), 0);
        assert!(cx.debug_bounds("update-dialog").is_some());
        assert!(cx.debug_bounds("update-error").is_some());
        workspace.read_with(cx, |view, _| {
            assert!(
                view.updates
                    .error
                    .as_deref()
                    .unwrap()
                    .contains("Network access is disabled")
            );
            assert!(view.updates.outcome.is_none());
        });
        let close = cx.debug_bounds("update-close").unwrap().center();
        cx.simulate_click(close, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("update-dialog").is_none());

        // Enabled network, nothing published on the preview channel yet.
        workspace.update(cx, |view, cx| {
            view.preferences.network_enabled = true;
            view.check_for_updates(cx);
        });
        wait_until(cx, &workspace, |view| {
            !view.updates.checking && view.updates.outcome.is_some()
        });
        assert!(cx.debug_bounds("update-open-release").is_none());
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.updates.outcome, Some(UpdateOutcome::NoRelease));
        });
        assert_eq!(http.request_count(), 1);
        assert_eq!(http.requests()[0].url, PREVIEW_RELEASES_ENDPOINT);

        // Enabled network: up to date.
        workspace.update(cx, |view, cx| view.check_for_updates(cx));
        wait_until(cx, &workspace, |view| {
            !view.updates.checking && view.updates.outcome.is_some()
        });
        assert!(cx.debug_bounds("update-dialog").is_some());
        assert!(cx.debug_bounds("update-status").is_some());
        assert!(cx.debug_bounds("update-open-release").is_none());
        assert_eq!(http.request_count(), 2);
        workspace.read_with(cx, |view, _| {
            assert_eq!(
                view.updates.outcome,
                Some(UpdateOutcome::UpToDate {
                    current: APP_VERSION.into()
                })
            );
        });

        // Enabled network: newer release shows version and release-page button.
        workspace.update(cx, |view, cx| view.check_for_updates(cx));
        wait_until(cx, &workspace, |view| {
            !view.updates.checking
                && matches!(view.updates.outcome, Some(UpdateOutcome::Available { .. }))
        });
        assert_eq!(http.request_count(), 3);
        assert!(cx.debug_bounds("update-open-release").is_some());
        workspace.read_with(cx, |view, _| {
            assert_eq!(
                view.updates.outcome,
                Some(UpdateOutcome::Available {
                    version: "99.0.0".into(),
                    release_url: format!("{RELEASES_BASE_URL}/tag/gpui-v99.0.0"),
                })
            );
        });
        // Clicking opens the release page; nothing is downloaded or installed.
        let open = cx.debug_bounds("update-open-release").unwrap().center();
        cx.simulate_click(open, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("update-dialog").is_some());
        let close = cx.debug_bounds("update-close").unwrap().center();
        cx.simulate_click(close, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("update-dialog").is_none());
    }
}

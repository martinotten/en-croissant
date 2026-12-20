//! Shared download-catalog state and UI helpers for the Puzzles, Databases
//! and Engines pages.
//!
//! Network access happens only after the user opens an Add dialog. Production
//! uses `ReqwestHttpClient` through the shared `ec-accounts::CatalogClient`
//! (which applies `NetworkPolicy`). Unit tests inject a mock `HttpClient` via
//! `Workspace::set_catalog_test_backend`; without that injection the test
//! default is offline so tests never touch the real network.

use crate::Workspace;
use crate::i18n::text as t;
use crate::theme;
use crate::ui::{activate_with_key, button, icon, icon_button};
use ec_accounts::{
    AccountsError, CancelToken, CatalogClient, CatalogError, HttpClient, HttpError, HttpRequest,
    HttpResponse, HttpStream, NetworkPolicy, ProgressEvent, ProgressSink,
};
use gpui::{Context, Div, ElementId, IntoElement, Stateful, Window, div, prelude::*, px, relative};
use std::future::Future;
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(crate) struct CatalogState {
    runtime: tokio::runtime::Runtime,
    client: CatalogClient,
}

impl CatalogState {
    pub(crate) fn new() -> Self {
        #[cfg(test)]
        {
            Self::with_http(Arc::new(OfflineHttpClient), NetworkPolicy::none())
        }
        #[cfg(not(test))]
        {
            #[cfg(debug_assertions)]
            if let Ok(dir) = std::env::var("EC_GPUI_CATALOG_MOCK") {
                return Self::with_http(
                    Arc::new(MockCatalogHttp::new(std::path::PathBuf::from(dir))),
                    NetworkPolicy::none(),
                );
            }
            Self::with_http(
                Arc::new(ec_accounts::ReqwestHttpClient::new()),
                NetworkPolicy::default(),
            )
        }
    }

    pub(crate) fn with_http(http: Arc<dyn HttpClient>, policy: NetworkPolicy) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("ec-catalog")
            .enable_all()
            .build()
            .expect("failed to create catalog runtime");
        Self {
            runtime,
            client: CatalogClient::new(http, policy),
        }
    }

    pub(crate) fn client(&self) -> CatalogClient {
        self.client.clone()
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
    ) -> Result<HttpResponse, HttpError> {
        if cancel.is_cancelled() {
            return Err(HttpError::Cancelled);
        }
        Err(HttpError::Transport(format!(
            "network disabled in tests: {}",
            request.url
        )))
    }

    async fn stream(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpStream, HttpError> {
        self.send(request, cancel).await?;
        unreachable!()
    }
}

/// Debug-only local catalog mock used by the visual smoke script
/// (`EC_GPUI_CATALOG_MOCK=<dir>` with `puzzle_databases.json`, `databases.json`
/// and `engines.json`). Release builds never compile this hook.
#[cfg(all(debug_assertions, not(test)))]
struct MockCatalogHttp {
    dir: std::path::PathBuf,
}

#[cfg(all(debug_assertions, not(test)))]
impl MockCatalogHttp {
    fn new(dir: std::path::PathBuf) -> Self {
        Self { dir }
    }

    fn file_for(&self, url: &str) -> Option<std::path::PathBuf> {
        if url.starts_with(ec_accounts::PUZZLE_CATALOG_URL) {
            Some(self.dir.join("puzzle_databases.json"))
        } else if url.starts_with(ec_accounts::DATABASE_CATALOG_URL) {
            Some(self.dir.join("databases.json"))
        } else if url.starts_with(ec_accounts::ENGINE_CATALOG_BASE_URL) {
            Some(self.dir.join("engines.json"))
        } else {
            None
        }
    }
}

#[cfg(all(debug_assertions, not(test)))]
#[async_trait::async_trait]
impl HttpClient for MockCatalogHttp {
    async fn send(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpResponse, HttpError> {
        if cancel.is_cancelled() {
            return Err(HttpError::Cancelled);
        }
        let Some(path) = self.file_for(&request.url) else {
            return Ok(HttpResponse {
                status: 404,
                status_text: "Not Found".into(),
                url: request.url,
                headers: ec_accounts::HttpHeaders::new(),
                body: Vec::new(),
            });
        };
        let body = std::fs::read(&path)
            .map_err(|error| HttpError::Transport(format!("{}: {error}", path.display())))?;
        Ok(HttpResponse {
            status: 200,
            status_text: "OK".into(),
            url: request.url,
            headers: ec_accounts::HttpHeaders::new().with("Content-Type", "application/json"),
            body,
        })
    }

    async fn stream(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpStream, HttpError> {
        if cancel.is_cancelled() {
            return Err(HttpError::Cancelled);
        }
        Err(HttpError::Transport(format!(
            "mock catalog downloads are unavailable: {}",
            request.url
        )))
    }
}

/// React `formatBytes` with two decimals and trailing zeros trimmed.
pub(crate) fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["Bytes", "KB", "MB", "GB", "TB"];
    if bytes == 0 {
        return "0 Bytes".to_string();
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    let rounded = (value * 100.0).round() / 100.0;
    let mut text = format!("{rounded:.2}");
    if text.contains('.') {
        while text.ends_with('0') {
            text.pop();
        }
        if text.ends_with('.') {
            text.pop();
        }
    }
    format!("{text} {}", UNITS[unit])
}

/// `formatNumber`-style grouping with commas.
pub(crate) fn format_count(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (index, ch) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum CatalogPhase {
    Downloading { percent: Option<f64> },
    Extracting,
}

#[derive(Clone, Debug)]
pub(crate) struct InstallJob {
    pub(crate) phase: CatalogPhase,
    pub(crate) cancel: CancelToken,
    pub(crate) generation: u64,
}

pub(crate) fn apply_progress(job: &mut InstallJob, event: &ProgressEvent) {
    if event.finished || event.progress >= 100.0 {
        job.phase = CatalogPhase::Extracting;
    } else {
        job.phase = CatalogPhase::Downloading {
            percent: Some(event.progress.clamp(0.0, 100.0)),
        };
    }
}

pub(crate) fn catalog_error_text(error: &CatalogError) -> Option<String> {
    match error {
        CatalogError::Accounts(AccountsError::Cancelled) => None,
        CatalogError::TargetExists(_) => Some(t("File already exists").to_string()),
        CatalogError::MissingDownloadLink => Some(t("Download failed").to_string()),
        other => Some(format!("{}: {other}", t("Download failed"))),
    }
}

pub(crate) fn spawn_task<T, Fut>(
    cx: &mut Context<Workspace>,
    state: &CatalogState,
    future: Fut,
    handler: impl FnOnce(&mut Workspace, T, &mut Context<Workspace>) + 'static,
) where
    T: Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let slot = Arc::new(Mutex::new(None::<T>));
    let task_slot = Arc::clone(&slot);
    state.runtime.spawn(async move {
        let value = future.await;
        if let Ok(mut slot) = task_slot.lock() {
            *slot = Some(value);
        }
    });
    let executor = cx.background_executor().clone();
    cx.spawn(async move |this, cx| {
        loop {
            let value = slot.lock().ok().and_then(|mut slot| slot.take());
            if let Some(value) = value {
                this.update(cx, |view, cx| {
                    handler(view, value, cx);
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
    })
    .detach();
}

/// Spawns a catalog install on the shared runtime and forwards progress events
/// from `ec_accounts::channel_sink` into GPUI state.
pub(crate) fn spawn_install<T, Fut>(
    cx: &mut Context<Workspace>,
    state: &CatalogState,
    cancel: CancelToken,
    build: impl FnOnce(Arc<dyn ProgressSink>, CancelToken) -> Fut + Send + 'static,
    mut on_event: impl FnMut(&mut Workspace, ProgressEvent) + 'static,
    mut on_done: impl FnMut(&mut Workspace, Result<T, CatalogError>, &mut Context<Workspace>) + 'static,
) where
    T: Send + 'static,
    Fut: Future<Output = Result<T, CatalogError>> + Send + 'static,
{
    let (mut rx, sink) = ec_accounts::channel_sink(128);
    let queue = Arc::new(Mutex::new(Vec::<ProgressEvent>::new()));
    let drain_queue = Arc::clone(&queue);
    state.runtime.spawn(async move {
        while let Some(event) = rx.recv().await {
            if let Ok(mut queue) = drain_queue.lock() {
                queue.push(event);
            }
        }
    });
    let slot = Arc::new(Mutex::new(None::<Result<T, CatalogError>>));
    let task_slot = Arc::clone(&slot);
    let future = build(sink, cancel);
    state.runtime.spawn(async move {
        let result = future.await;
        if let Ok(mut slot) = task_slot.lock() {
            *slot = Some(result);
        }
    });
    let executor = cx.background_executor().clone();
    cx.spawn(async move |this, cx| {
        let mut result: Option<Result<T, CatalogError>> = None;
        let mut waited = false;
        loop {
            let events: Vec<ProgressEvent> = queue
                .lock()
                .ok()
                .map(|mut queue| queue.drain(..).collect())
                .unwrap_or_default();
            let got = if result.is_none() {
                slot.lock().ok().and_then(|mut slot| slot.take())
            } else {
                None
            };
            if got.is_some() {
                result = got;
                waited = false;
            } else if result.is_some() {
                waited = true;
            }
            if !events.is_empty()
                && this
                    .update(cx, |view, _| {
                        for event in events {
                            on_event(view, event);
                        }
                    })
                    .is_err()
            {
                return;
            }
            if waited && result.is_some() {
                let result = result.take().unwrap();
                let mut done = false;
                if this
                    .update(cx, |view, cx| {
                        on_done(view, result, cx);
                        done = true;
                    })
                    .is_err()
                {
                    return;
                }
                if done {
                    return;
                }
            }
            executor.timer(Duration::from_millis(10)).await;
            if this.update(cx, |_, _| ()).is_err() {
                return;
            }
        }
    })
    .detach();
}

/// Progress/install control shared by the three catalog dialogs. Shows
/// `Install`, `Downloading n%`, `Extracting` or `Installed`, plus a Cancel
/// action while a job is active.
#[allow(clippy::too_many_arguments)]
pub(crate) fn install_control(
    cx: &mut Context<Workspace>,
    id: String,
    debug: String,
    installed: bool,
    job: Option<&InstallJob>,
    disabled: bool,
    on_install: impl Fn(&mut Workspace, &mut Window, &mut Context<Workspace>) + 'static,
    on_cancel: impl Fn(&mut Workspace, &mut Window, &mut Context<Workspace>) + 'static,
) -> Div {
    let in_progress = job.is_some();
    let label = if installed {
        t("Installed").to_string()
    } else if let Some(job) = job {
        match &job.phase {
            CatalogPhase::Downloading {
                percent: Some(percent),
            } => format!("{} {:.0}%", t("Downloading"), percent.clamp(0.0, 100.0)),
            CatalogPhase::Downloading { percent: None } => t("Downloading").to_string(),
            CatalogPhase::Extracting => t("Extracting").to_string(),
        }
    } else {
        t("Install").to_string()
    };
    let fill = job.map(|job| match &job.phase {
        CatalogPhase::Downloading {
            percent: Some(percent),
        } => (*percent / 100.0).clamp(0.0, 1.0),
        CatalogPhase::Downloading { percent: None } => 0.0,
        CatalogPhase::Extracting => 1.0,
    });
    let actionable = !installed && !in_progress && !disabled;
    let debug_button = debug.clone();
    let install_fn = Rc::new(on_install);
    let install_click = Rc::clone(&install_fn);
    let install_key = Rc::clone(&install_fn);

    let mut control = div()
        .id(ElementId::from(id.clone()))
        .debug_selector(move || debug_button.clone())
        .role(gpui::Role::Button)
        .aria_label(label.clone())
        .tab_index(if actionable { 0 } else { -1 })
        .relative()
        .flex()
        .items_center()
        .justify_center()
        .w_full()
        .h(px(theme::CONTROL_HEIGHT))
        .rounded(px(theme::RADIUS_SM))
        .overflow_hidden()
        .bg(theme::primary())
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .font_weight(theme::WEIGHT_MEDIUM)
        .text_color(theme::text_bright());
    if !actionable {
        control = control.opacity(0.65);
    }
    if actionable {
        control = control
            .cursor_pointer()
            .focus(|style| style.border_1().border_color(theme::focus_ring()))
            .hover(|style| style.bg(theme::primary_hover()))
            .on_click(cx.listener(move |view, _, window, cx| {
                install_click(view, window, cx);
            }))
            .on_key_down(
                cx.listener(move |view, event: &gpui::KeyDownEvent, window, cx| {
                    if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                        install_key(view, window, cx);
                    }
                }),
            );
    }
    if let Some(percent) = fill {
        control = control.child(
            div().absolute().inset_0().flex().child(
                div()
                    .h_full()
                    .w(relative(percent as f32))
                    .bg(theme::primary_hover()),
            ),
        );
    }
    control = control.child(div().relative().child(label));

    let mut row = div()
        .flex()
        .items_center()
        .gap(px(8.))
        .min_w_0()
        .w_full()
        .child(div().flex_1().min_w_0().child(control));
    if job.is_some() {
        let cancel_fn = Rc::new(on_cancel);
        let cancel_click = Rc::clone(&cancel_fn);
        let cancel_key = Rc::clone(&cancel_fn);
        let debug_cancel = format!("{debug}-cancel");
        let cancel = icon_button(format!("{id}-cancel"), "x", "Cancel", false, 32.)
            .debug_selector(move || debug_cancel.clone())
            .on_click(cx.listener(move |view, _, window, cx| {
                cancel_click(view, window, cx);
            }));
        let cancel = activate_with_key(cancel, cx, move |view, window, cx| {
            cancel_key(view, window, cx);
        });
        row = row.child(cancel);
    }
    row
}

/// Red fetch-error alert with title, message and a Retry button.
pub(crate) fn catalog_error_alert(
    cx: &mut Context<Workspace>,
    debug: &'static str,
    message: String,
    on_retry: impl Fn(&mut Workspace, &mut Window, &mut Context<Workspace>) + 'static,
) -> Div {
    let retry = Rc::new(on_retry);
    let retry_click = Rc::clone(&retry);
    let retry_key = Rc::clone(&retry);
    let retry_debug = format!("{debug}-retry");
    let retry_button = button("Retry")
        .debug_selector(move || retry_debug.clone())
        .on_click(cx.listener(move |view, _, window, cx| {
            retry_click(view, window, cx);
        }));
    let retry_button = activate_with_key(retry_button, cx, move |view, window, cx| {
        retry_key(view, window, cx);
    });
    div()
        .debug_selector(move || format!("{debug}-error"))
        .flex()
        .items_start()
        .gap(px(10.))
        .p(px(theme::SPACE_SM))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::danger().opacity(0.5))
        .bg(theme::danger().opacity(0.1))
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(theme::danger())
        .child(icon("alert-triangle", 16., theme::danger()))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap(px(2.))
                .child(div().font_weight(theme::WEIGHT_SEMIBOLD).child(t("Error")))
                .child(div().min_w_0().child(message)),
        )
        .child(retry_button)
}

/// Shared modal shell matching the report dialog style.
#[allow(clippy::too_many_arguments)]
pub(crate) fn modal_shell(
    id: &'static str,
    title: &'static str,
    close: fn(&mut Workspace, &mut gpui::Window, &mut gpui::Context<Workspace>),
    body: impl IntoElement,
    width: f32,
    max_height: f32,
    focus: &gpui::FocusHandle,
    cx: &mut gpui::Context<Workspace>,
) -> Stateful<Div> {
    div()
        .id(id)
        .debug_selector(move || id.into())
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(theme::dim_black())
        .child(
            card_shell(width, max_height)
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
                                .child(t(title)),
                        )
                        .child(activate_with_key(
                            icon_button(format!("{id}-close"), "x", "Close", false, 28.)
                                .debug_selector(move || format!("{id}-close"))
                                .track_focus(focus)
                                .on_click(
                                    cx.listener(move |view, _, window, cx| close(view, window, cx)),
                                ),
                            cx,
                            close,
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h_0()
                        .min_w_0()
                        .overflow_hidden()
                        .child(body),
                ),
        )
}

fn card_shell(width: f32, max_height: f32) -> Div {
    div()
        .flex()
        .flex_col()
        .w(px(width))
        .max_w_full()
        .max_h(px(max_height))
        .min_w_0()
        .overflow_hidden()
        .rounded(px(theme::RADIUS_MD))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
}

/// Ensures a directory exists, returning a translated error string on failure.
pub(crate) fn ensure_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|error| format!("{}: {error}", t("Download failed")))
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use ec_accounts::{
        ByteStream, CancelToken, HttpClient, HttpError, HttpHeaders, HttpRequest, HttpResponse,
        HttpStream,
    };

    pub(crate) struct MockReply {
        status: u16,
        body: Vec<u8>,
        chunks: Option<(Vec<Vec<u8>>, std::time::Duration)>,
        headers: HttpHeaders,
    }

    impl MockReply {
        fn plain(status: u16, body: Vec<u8>) -> Self {
            Self {
                status,
                body,
                chunks: None,
                headers: HttpHeaders::new(),
            }
        }

        pub(crate) fn json(value: serde_json::Value) -> Self {
            Self::plain(200, serde_json::to_vec(&value).unwrap())
        }

        pub(crate) fn text(body: impl Into<String>) -> Self {
            Self::plain(200, body.into().into_bytes())
        }

        pub(crate) fn bytes(body: impl Into<Vec<u8>>) -> Self {
            Self::plain(200, body.into())
        }

        pub(crate) fn chunks_delayed(chunks: Vec<Vec<u8>>, delay: std::time::Duration) -> Self {
            Self {
                status: 200,
                body: Vec::new(),
                chunks: Some((chunks, delay)),
                headers: HttpHeaders::new(),
            }
        }

        pub(crate) fn status(status: u16) -> Self {
            Self::plain(status, Vec::new())
        }

        pub(crate) fn with_header(mut self, name: &str, value: &str) -> Self {
            self.headers = self.headers.with(name, value);
            self
        }
    }

    pub(crate) struct TestHttp {
        queue: Mutex<VecDeque<MockReply>>,
        requests: Mutex<Vec<HttpRequest>>,
    }

    impl TestHttp {
        pub(crate) fn new(replies: Vec<MockReply>) -> Arc<Self> {
            Arc::new(Self {
                queue: Mutex::new(replies.into()),
                requests: Mutex::new(Vec::new()),
            })
        }

        pub(crate) fn requests(&self) -> Vec<HttpRequest> {
            self.requests.lock().unwrap().clone()
        }

        pub(crate) fn request_count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
    }

    #[async_trait]
    impl HttpClient for TestHttp {
        async fn send(
            &self,
            request: HttpRequest,
            cancel: &CancelToken,
        ) -> Result<HttpResponse, HttpError> {
            if cancel.is_cancelled() {
                return Err(HttpError::Cancelled);
            }
            self.requests.lock().unwrap().push(request.clone());
            let reply = self
                .queue
                .lock()
                .unwrap()
                .pop_front()
                .expect("TestHttp has no queued reply");
            let mut headers = reply.headers;
            if headers.get("Content-Type").is_none() {
                headers = headers.with("Content-Type", "application/json");
            }
            Ok(HttpResponse {
                status: reply.status,
                status_text: if reply.status == 200 { "OK" } else { "Error" }.into(),
                url: request.url,
                headers,
                body: reply.body,
            })
        }

        async fn stream(
            &self,
            request: HttpRequest,
            cancel: &CancelToken,
        ) -> Result<HttpStream, HttpError> {
            if cancel.is_cancelled() {
                return Err(HttpError::Cancelled);
            }
            self.requests.lock().unwrap().push(request.clone());
            let reply = self
                .queue
                .lock()
                .unwrap()
                .pop_front()
                .expect("TestHttp has no queued reply");
            let content_length = if let Some((chunks, _)) = &reply.chunks {
                Some(chunks.iter().map(|chunk| chunk.len() as u64).sum())
            } else {
                Some(reply.body.len() as u64)
            };
            let body: ByteStream = if let Some((chunks, delay)) = reply.chunks {
                Box::pin(futures_util::stream::unfold(
                    (chunks.into_iter(), delay, true),
                    |(mut chunks, delay, first)| async move {
                        let chunk = chunks.next()?;
                        if !first && !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        Some((Ok(chunk), (chunks, delay, false)))
                    },
                ))
            } else {
                Box::pin(futures_util::stream::once(async move { Ok(reply.body) }))
            };
            Ok(HttpStream {
                status: reply.status,
                status_text: if reply.status == 200 { "OK" } else { "Error" }.into(),
                url: request.url,
                headers: reply.headers,
                content_length,
                body,
            })
        }
    }
}

//! Workspace state and lifecycle for the optional ChessQ model download.
//!
//! UI rendering lives in `vision_model_ui.rs`; network/file verification lives
//! in `vision_model.rs`. This module parks recognition requests while the
//! modal is open, enforces the Settings network switch and ADR-012 (nothing
//! downloads without an explicit click), polls progress and resumes the
//! original recognition after a verified install.

use crate::Workspace;
use crate::catalog::format_bytes;
use crate::i18n::text as t;
use crate::vision_model::{self, MODEL_BYTES, ModelError};
use ec_accounts::{CancelToken, HttpClient, NetworkClient, NetworkPolicy};
use gpui::{AppContext, Context, Task, Window};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum VisionRequest {
    Diagram(PathBuf),
    Info(PathBuf),
    HomeImport(PathBuf),
}

#[derive(Clone, Debug)]
pub(crate) struct VisionDialog {
    pub(crate) request: VisionRequest,
}

type DownloadResult = Result<PathBuf, ModelError>;
type DownloadSlot = Arc<Mutex<Option<DownloadResult>>>;

pub(crate) struct VisionModelState {
    client: Arc<dyn HttpClient>,
    pub(crate) downloading: bool,
    pub(crate) progress_bytes: Arc<AtomicU64>,
    pub(crate) progress_total: u64,
    pub(crate) error: Option<String>,
    pub(crate) dialog: Option<VisionDialog>,
    cancel: Option<CancelToken>,
    generation: u64,
    download_job: Option<Task<()>>,
    #[cfg(test)]
    pub(crate) ignore_dev_model: bool,
}

#[cfg(test)]
struct OfflineHttpClient;

#[cfg(test)]
#[async_trait::async_trait]
impl HttpClient for OfflineHttpClient {
    async fn send(
        &self,
        request: ec_accounts::HttpRequest,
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
        request: ec_accounts::HttpRequest,
        cancel: &CancelToken,
    ) -> Result<ec_accounts::HttpStream, ec_accounts::HttpError> {
        self.send(request, cancel).await?;
        unreachable!()
    }
}

impl VisionModelState {
    pub(crate) fn new() -> Self {
        #[cfg(test)]
        let (http, policy): (Arc<dyn HttpClient>, NetworkPolicy) =
            (Arc::new(OfflineHttpClient), NetworkPolicy::none());
        #[cfg(not(test))]
        let (http, policy): (Arc<dyn HttpClient>, NetworkPolicy) = (
            Arc::new(ec_accounts::ReqwestHttpClient::new()),
            NetworkPolicy::default(),
        );
        Self::with_http(http, policy)
    }

    pub(crate) fn with_http(http: Arc<dyn HttpClient>, policy: NetworkPolicy) -> Self {
        Self {
            client: NetworkClient::with_policy(http, policy).into_arc(),
            downloading: false,
            progress_bytes: Arc::new(AtomicU64::new(0)),
            progress_total: MODEL_BYTES,
            error: None,
            dialog: None,
            cancel: None,
            generation: 0,
            download_job: None,
            #[cfg(test)]
            ignore_dev_model: false,
        }
    }

    pub(crate) fn progress_percent(&self) -> f32 {
        let total = self.progress_total.max(1);
        let done = self.progress_bytes.load(Ordering::Relaxed).min(total);
        (done as f64 / total as f64 * 100.0) as f32
    }

    pub(crate) fn progress_label(&self) -> String {
        let total = self.progress_total;
        let done = self.progress_bytes.load(Ordering::Relaxed).min(total);
        format!(
            "{} {} / {} ({:.0}%)",
            t("Downloading…"),
            format_bytes(done),
            format_bytes(total),
            self.progress_percent()
        )
    }
}

impl Drop for VisionModelState {
    fn drop(&mut self) {
        if let Some(cancel) = &self.cancel {
            cancel.cancel();
        }
    }
}

fn offline_message() -> String {
    t("Network access is disabled in Settings. Enable it to download the board recognition model.")
        .to_string()
}

fn model_error_message(error: &ModelError) -> String {
    match error {
        ModelError::Cancelled => String::new(),
        ModelError::AlreadyInstalled(_) => t("Board recognition model already exists.").to_string(),
        ModelError::ChecksumMismatch { .. } => {
            t("Board recognition model failed SHA-256 verification.").to_string()
        }
        ModelError::SizeMismatch { .. } => {
            t("Board recognition model has the wrong size.").to_string()
        }
        ModelError::Network(detail) | ModelError::Io(detail) => {
            format!("{}: {detail}", t("Board recognition model download failed"))
        }
    }
}

fn spawn_vision_poll(cx: &mut Context<Workspace>, generation: u64, slot: DownloadSlot) {
    let executor = cx.background_executor().clone();
    cx.spawn(async move |this, cx| {
        loop {
            let result = slot.lock().ok().and_then(|mut slot| slot.take());
            let done = this
                .update(cx, |view, cx| {
                    if view.vision_model.generation != generation {
                        return true;
                    }
                    if let Some(result) = result {
                        view.finish_vision_download(result, cx);
                        true
                    } else {
                        cx.notify();
                        false
                    }
                })
                .unwrap_or(true);
            if done {
                return;
            }
            executor.timer(Duration::from_millis(50)).await;
        }
    })
    .detach();
}

impl Workspace {
    pub(crate) fn ensure_vision_model(
        &mut self,
        request: VisionRequest,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) -> Option<PathBuf> {
        #[cfg(test)]
        let allow_dev = !self.vision_model.ignore_dev_model;
        #[cfg(not(test))]
        let allow_dev = true;
        if let Some(path) = vision_model::resolve_model(self.profile_dir.as_deref(), allow_dev) {
            return Some(path);
        }
        self.open_vision_model_dialog(request, window, cx);
        None
    }

    fn open_vision_model_dialog(
        &mut self,
        request: VisionRequest,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        self.vision_model.dialog = Some(VisionDialog { request });
        if !self.vision_model.downloading {
            self.vision_model.error = None;
        }
        if !self.preferences.network_enabled {
            self.vision_model.error = Some(offline_message());
        }
        if let Some(window) = window {
            self.remember_dialog_opener(window, cx);
            self.focus_dialog_control(window, cx);
        }
        cx.notify();
    }

    fn stop_vision_download(&mut self) {
        self.vision_model.generation = self.vision_model.generation.wrapping_add(1);
        if let Some(cancel) = self.vision_model.cancel.take() {
            cancel.cancel();
        }
        self.vision_model.download_job = None;
        self.vision_model.downloading = false;
        self.vision_model.progress_bytes.store(0, Ordering::Relaxed);
        self.vision_model.error = None;
    }

    pub(crate) fn cancel_vision_download(&mut self, cx: &mut Context<Self>) {
        self.stop_vision_download();
        cx.notify();
    }

    pub(crate) fn cancel_vision_model_dialog(
        &mut self,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        if self.vision_model.downloading {
            self.stop_vision_download();
        }
        self.vision_model.dialog = None;
        self.vision_model.error = None;
        if let Some(window) = window {
            self.restore_dialog_opener(window, cx);
        }
        cx.notify();
    }

    pub(crate) fn start_vision_download(&mut self, cx: &mut Context<Self>) {
        if self.vision_model.downloading {
            return;
        }
        if !self.preferences.network_enabled {
            self.vision_model.error = Some(offline_message());
            cx.notify();
            return;
        }
        let Some(profile_dir) = self.profile_dir.clone() else {
            self.vision_model.error = Some(t("Profile directory unavailable").to_string());
            cx.notify();
            return;
        };
        if vision_model::installed_bytes(Some(&profile_dir)).is_some() {
            self.finish_vision_download(Ok(vision_model::installed_path(&profile_dir)), cx);
            return;
        }
        self.begin_vision_download(profile_dir, cx);
    }

    fn begin_vision_download(&mut self, profile_dir: PathBuf, cx: &mut Context<Self>) {
        self.vision_model.generation = self.vision_model.generation.wrapping_add(1);
        let generation = self.vision_model.generation;
        let cancel = CancelToken::new();
        self.vision_model.cancel = Some(cancel.clone());
        self.vision_model.downloading = true;
        self.vision_model.progress_bytes.store(0, Ordering::Relaxed);
        self.vision_model.progress_total = MODEL_BYTES;
        self.vision_model.error = None;
        let client = Arc::clone(&self.vision_model.client);
        let progress = Arc::clone(&self.vision_model.progress_bytes);
        let slot: DownloadSlot = Arc::new(Mutex::new(None));
        let task_slot = Arc::clone(&slot);
        let callback: Arc<dyn Fn(u64, u64) + Send + Sync> = Arc::new(move |done, _| {
            progress.store(done, Ordering::Relaxed);
        });
        self.vision_model.download_job = Some(cx.background_spawn(async move {
            let result = vision_model::download_model(client, profile_dir, cancel, callback).await;
            if let Ok(mut slot) = task_slot.lock() {
                *slot = Some(result);
            }
        }));
        spawn_vision_poll(cx, generation, slot);
        cx.notify();
    }

    fn finish_vision_download(&mut self, result: DownloadResult, cx: &mut Context<Self>) {
        self.vision_model.downloading = false;
        self.vision_model.cancel = None;
        self.vision_model.download_job = None;
        match result {
            Ok(path) => {
                self.vision_model
                    .progress_bytes
                    .store(MODEL_BYTES, Ordering::Relaxed);
                self.vision_model.error = None;
                if let Some(dialog) = self.vision_model.dialog.take() {
                    self.continue_vision_request(dialog.request, path, cx);
                }
            }
            Err(ModelError::Cancelled) => {
                self.vision_model.progress_bytes.store(0, Ordering::Relaxed);
                self.vision_model.error = None;
            }
            Err(error) => {
                self.vision_model.error = Some(model_error_message(&error));
            }
        }
        cx.notify();
    }

    fn continue_vision_request(
        &mut self,
        request: VisionRequest,
        weights: PathBuf,
        cx: &mut Context<Self>,
    ) {
        match request {
            VisionRequest::Diagram(path) => self.recognize_diagram(path, weights, cx),
            VisionRequest::Info(path) => self.recognize_info_diagram(path, weights, cx),
            VisionRequest::HomeImport(path) => {
                self.recognize_home_import_image(path, weights, cx);
            }
        }
    }

    pub(crate) fn remove_vision_model(&mut self, cx: &mut Context<Self>) {
        let Some(profile_dir) = self.profile_dir.clone() else {
            self.vision_model.error = Some(t("Profile directory unavailable").to_string());
            cx.notify();
            return;
        };
        match vision_model::remove_installed_model(&profile_dir) {
            Ok(_) => self.vision_model.error = None,
            Err(error) => {
                self.vision_model.error = Some(format!(
                    "{}: {error}",
                    t("Failed to remove board recognition model")
                ));
            }
        }
        cx.notify();
    }

    pub(crate) fn vision_model_status_label(&self) -> String {
        if self.vision_model.downloading {
            return self.vision_model.progress_label();
        }
        match vision_model::installed_bytes(self.profile_dir.as_deref()) {
            Some(bytes) => format!("{} ({})", t("Installed"), format_bytes(bytes)),
            None => t("Not installed").to_string(),
        }
    }
}

#[cfg(test)]
#[path = "vision_model_state_tests.rs"]
mod tests;

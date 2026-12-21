//! Optional ChessQ board-recognition model download, verification and layout.
//!
//! The model is not bundled with GPUI installers. It is downloaded only after
//! an explicit user action (ADR-012), streamed through the shared
//! `ec_accounts` HTTP stack, written to a temporary file in the profile
//! `models/` directory, fsynced, verified by size and SHA-256 and then
//! atomically renamed. Notice and licence texts are embedded and written next
//! to the installed model.
//!
//! Resolution order: `EC_VISION_MODEL` override, then the profile model, then
//! (debug builds only) the repository development copy. Release builds never
//! use repository paths. The URL is pinned to the upstream commit currently;
//! it can later move to a Tempozug release asset without changing the file
//! name, size or checksum checks.

use ec_accounts::{
    AccountsError, CancelToken, HttpClient, HttpError, HttpRequest, HttpStream, NoopLogSink,
    ProgressEvent, ProgressSink,
};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fmt;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(crate) const MODEL_FILE: &str = "chessq-lite-v4.safetensors";
pub(crate) const MODEL_ENV: &str = "EC_VISION_MODEL";
pub(crate) const MODEL_BYTES: u64 = 63_147_914;
pub(crate) const MODEL_SHA256: &str =
    "fd269bcfdefe6208b75490d7ac72524c0970f8212470a88012ce755b5f092d10";
pub(crate) const MODEL_URL: &str = crate::brand::VISION_MODEL_URL;
pub(crate) const MODEL_SOURCE: &str = crate::brand::VISION_MODEL_SOURCE;
pub(crate) const MODEL_LICENSE: &str = "PolyForm Noncommercial 1.0.0";
pub(crate) const NOTICE_CHESSQ: &str = include_str!("../assets/vision/NOTICE-ChessQ");
pub(crate) const LICENSE_CHESSQ: &str = include_str!("../assets/vision/LICENSE-ChessQ");
pub(crate) const LICENSE_DINOV2: &str = include_str!("../assets/vision/LICENSE-DINOv2");

const LICENSE_FILES: [(&str, &str); 3] = [
    ("NOTICE-ChessQ", NOTICE_CHESSQ),
    ("LICENSE-ChessQ", LICENSE_CHESSQ),
    ("LICENSE-DINOv2", LICENSE_DINOV2),
];

/// Checksum, size and URL bundled as one value (tests may use a small fixture).
#[derive(Clone, Copy, Debug)]
pub(crate) struct DownloadSpec {
    pub url: &'static str,
    pub bytes: u64,
    pub sha256: &'static str,
}

pub(crate) const MODEL_SPEC: DownloadSpec = DownloadSpec {
    url: MODEL_URL,
    bytes: MODEL_BYTES,
    sha256: MODEL_SHA256,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ModelStatus {
    Missing,
    Installed { path: PathBuf, bytes: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ModelError {
    AlreadyInstalled(PathBuf),
    Cancelled,
    Network(String),
    SizeMismatch { expected: u64, actual: u64 },
    ChecksumMismatch { expected: String, actual: String },
    Io(String),
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyInstalled(path) => {
                write!(f, "model already exists at {}", path.display())
            }
            Self::Cancelled => f.write_str("download cancelled"),
            Self::Network(message) => write!(f, "network error: {message}"),
            Self::SizeMismatch { expected, actual } => {
                write!(f, "size mismatch: expected {expected}, got {actual}")
            }
            Self::ChecksumMismatch { expected, actual } => {
                write!(f, "SHA-256 mismatch: expected {expected}, got {actual}")
            }
            Self::Io(message) => write!(f, "file error: {message}"),
        }
    }
}

impl std::error::Error for ModelError {}

fn io_error(error: io::Error) -> ModelError {
    ModelError::Io(error.to_string())
}

pub(crate) fn installed_path(profile_dir: &Path) -> PathBuf {
    profile_dir.join("models").join(MODEL_FILE)
}

pub(crate) fn status(profile_dir: Option<&Path>) -> ModelStatus {
    let Some(dir) = profile_dir else {
        return ModelStatus::Missing;
    };
    let path = installed_path(dir);
    match fs::metadata(&path) {
        Ok(meta) if meta.is_file() => ModelStatus::Installed {
            path,
            bytes: meta.len(),
        },
        _ => ModelStatus::Missing,
    }
}

pub(crate) fn installed_bytes(profile_dir: Option<&Path>) -> Option<u64> {
    match status(profile_dir) {
        ModelStatus::Installed { bytes, .. } => Some(bytes),
        ModelStatus::Missing => None,
    }
}

fn resolve_order(
    override_path: Option<&OsStr>,
    profile: Option<&Path>,
    dev: Option<&Path>,
) -> Option<PathBuf> {
    override_path
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_file())
        .or_else(|| profile.filter(|path| path.is_file()).map(Path::to_path_buf))
        .or_else(|| dev.filter(|path| path.is_file()).map(Path::to_path_buf))
}

#[cfg(debug_assertions)]
fn dev_model_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../src-tauri/resources/vision")
        .join(MODEL_FILE)
}

/// Resolves the model path in the documented order. `allow_dev` is only used
/// by tests to simulate a missing development copy; release builds compile
/// the repository path out entirely.
pub(crate) fn resolve_model(profile_dir: Option<&Path>, allow_dev: bool) -> Option<PathBuf> {
    let override_path = std::env::var_os(MODEL_ENV);
    let profile = profile_dir.map(installed_path);
    #[cfg(debug_assertions)]
    let dev = allow_dev.then(dev_model_path);
    #[cfg(not(debug_assertions))]
    let dev: Option<PathBuf> = {
        let _ = allow_dev;
        None
    };
    resolve_order(override_path.as_deref(), profile.as_deref(), dev.as_deref())
}

/// Deletes the installed model and its notice/licence files.
pub(crate) fn remove_installed_model(profile_dir: &Path) -> io::Result<bool> {
    let model = installed_path(profile_dir);
    let mut removed = false;
    for path in std::iter::once(model.clone()).chain(LICENSE_FILES.iter().map(|(name, _)| {
        model
            .parent()
            .map(|dir| dir.join(name))
            .unwrap_or_else(|| PathBuf::from(name))
    })) {
        match fs::remove_file(&path) {
            Ok(()) => removed = true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    if let Some(dir) = model.parent() {
        let _ = fs::remove_dir(dir);
    }
    Ok(removed)
}

fn write_license_files(dir: &Path) -> io::Result<()> {
    for (name, text) in LICENSE_FILES {
        fs::write(dir.join(name), text)?;
    }
    Ok(())
}

fn sha256_file(file: &mut File) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

struct UserAgentClient {
    inner: Arc<dyn HttpClient>,
    user_agent: String,
}

#[async_trait::async_trait]
impl HttpClient for UserAgentClient {
    async fn send(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<ec_accounts::HttpResponse, HttpError> {
        let request = request.header("User-Agent", self.user_agent.clone());
        self.inner.send(request, cancel).await
    }

    async fn stream(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpStream, HttpError> {
        let request = request.header("User-Agent", self.user_agent.clone());
        self.inner.stream(request, cancel).await
    }
}

struct ProgressAdapter {
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    total: u64,
}

impl ProgressSink for ProgressAdapter {
    fn emit(&self, event: ProgressEvent) {
        let fraction = event.progress.clamp(0.0, 100.0) / 100.0;
        let done = ((self.total as f64) * fraction).round() as u64;
        (self.progress)(done.min(self.total), self.total);
    }
}

fn verify_download(
    temp: &mut tempfile::NamedTempFile,
    spec: DownloadSpec,
) -> Result<(), ModelError> {
    temp.as_file_mut().sync_all().map_err(io_error)?;
    let actual_size = temp.as_file().metadata().map_err(io_error)?.len();
    if actual_size != spec.bytes {
        return Err(ModelError::SizeMismatch {
            expected: spec.bytes,
            actual: actual_size,
        });
    }
    temp.as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(io_error)?;
    let actual = sha256_file(temp.as_file_mut()).map_err(io_error)?;
    if !actual.eq_ignore_ascii_case(spec.sha256) {
        return Err(ModelError::ChecksumMismatch {
            expected: spec.sha256.to_string(),
            actual,
        });
    }
    Ok(())
}

async fn fetch_to_temp(
    client: Arc<dyn HttpClient>,
    temp_path: &Path,
    cancel: &CancelToken,
    progress: &Arc<dyn Fn(u64, u64) + Send + Sync>,
    spec: DownloadSpec,
) -> Result<(), ModelError> {
    let http: Arc<dyn HttpClient> = Arc::new(UserAgentClient {
        inner: client,
        user_agent: ec_accounts::api_user_agent(Some(env!("CARGO_PKG_VERSION"))),
    });
    let sink = ProgressAdapter {
        progress: Arc::clone(progress),
        total: spec.bytes,
    };
    let result = ec_accounts::download_file(
        http.as_ref(),
        "board-recognition-model",
        spec.url,
        temp_path,
        None,
        true,
        Some(spec.bytes),
        &sink,
        &NoopLogSink,
        cancel,
    )
    .await;
    match result {
        Ok(()) => Ok(()),
        Err(AccountsError::Cancelled) => Err(ModelError::Cancelled),
        Err(error) => Err(ModelError::Network(error.to_string())),
    }
}

fn persist_verified(
    mut temp: tempfile::NamedTempFile,
    dir: &Path,
    target: &Path,
    cancel: &CancelToken,
    spec: DownloadSpec,
) -> Result<(), ModelError> {
    cancel.check().map_err(|_| ModelError::Cancelled)?;
    verify_download(&mut temp, spec)?;
    cancel.check().map_err(|_| ModelError::Cancelled)?;
    write_license_files(dir).map_err(io_error)?;
    temp.persist_noclobber(target).map_err(|error| {
        if error.error.kind() == io::ErrorKind::AlreadyExists {
            ModelError::AlreadyInstalled(target.to_path_buf())
        } else {
            ModelError::Io(error.error.to_string())
        }
    })?;
    Ok(())
}

async fn download_inner(
    client: Arc<dyn HttpClient>,
    profile_dir: PathBuf,
    cancel: CancelToken,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    spec: DownloadSpec,
) -> Result<PathBuf, ModelError> {
    cancel.check().map_err(|_| ModelError::Cancelled)?;
    let target = installed_path(&profile_dir);
    if target.exists() {
        return Err(ModelError::AlreadyInstalled(target));
    }
    let dir = target
        .parent()
        .ok_or_else(|| ModelError::Io("model path has no directory".into()))?
        .to_path_buf();
    fs::create_dir_all(&dir).map_err(io_error)?;
    let temp = tempfile::NamedTempFile::new_in(&dir).map_err(io_error)?;
    let temp_path = temp.path().to_path_buf();
    fetch_to_temp(Arc::clone(&client), &temp_path, &cancel, &progress, spec).await?;
    persist_verified(temp, &dir, &target, &cancel, spec)?;
    progress(spec.bytes, spec.bytes);
    Ok(target)
}

/// Downloads and verifies `spec` into the profile `models/` directory.
pub(crate) async fn download_spec(
    client: Arc<dyn HttpClient>,
    profile_dir: PathBuf,
    cancel: CancelToken,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    spec: DownloadSpec,
) -> Result<PathBuf, ModelError> {
    ec_accounts::http::run_in_tokio(async move {
        download_inner(client, profile_dir, cancel, progress, spec).await
    })
    .await
}

/// Downloads, verifies and installs the optional ChessQ model.
pub(crate) async fn download_model(
    client: Arc<dyn HttpClient>,
    profile_dir: PathBuf,
    cancel: CancelToken,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
) -> Result<PathBuf, ModelError> {
    download_spec(client, profile_dir, cancel, progress, MODEL_SPEC).await
}

#[cfg(test)]
#[path = "vision_model_tests.rs"]
mod tests;

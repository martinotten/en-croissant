//! Remote download catalogs (puzzles, databases, engines) and safe install
//! helpers shared by the GPUI and Tauri shells.
//!
//! The catalog endpoints and JSON shapes match the React hooks and utilities:
//! - `GET https://www.encroissant.org/puzzle_databases`
//! - `GET https://www.encroissant.org/databases`
//! - `GET https://www.encroissant.org/engines?os=<os>&bmi2=<bool>`
//!
//! Installs stream to a temporary file in the destination directory and only
//! rename (or move extracted archive contents) after the download succeeds.
//! Existing files are never overwritten; partial files are removed on cancel
//! or failure.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use crate::cancel::CancelToken;
use crate::download::{extract_archive_file, is_archive_url};
use crate::error::{AccountsError, HttpError};
use crate::http::{HttpClient, HttpRequest, NetworkClient, NetworkPolicy};
use crate::ports::{LogSink, ProgressEvent, ProgressSink};

pub const PUZZLE_CATALOG_URL: &str = crate::brand::PUZZLE_CATALOG_URL;
pub const DATABASE_CATALOG_URL: &str = crate::brand::DATABASE_CATALOG_URL;
pub const ENGINE_CATALOG_BASE_URL: &str = crate::brand::ENGINE_CATALOG_BASE_URL;

/// Entry from the puzzle catalog (`GET /puzzle_databases`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PuzzleCatalogEntry {
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, rename = "puzzleCount", alias = "puzzle_count")]
    pub puzzle_count: u64,
    #[serde(default, rename = "storageSize", alias = "storage_size")]
    pub storage_size: u64,
    #[serde(default)]
    pub path: String,
    #[serde(default, rename = "downloadLink", alias = "download_link")]
    pub download_link: Option<String>,
}

/// Entry from the database catalog (`GET /databases`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseCatalogEntry {
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, alias = "gameCount")]
    pub game_count: u64,
    #[serde(default, alias = "playerCount")]
    pub player_count: u64,
    #[serde(default, alias = "storageSize")]
    pub storage_size: u64,
    #[serde(default, rename = "downloadLink", alias = "download_link")]
    pub download_link: Option<String>,
}

/// Entry from the engine catalog (`GET /engines?os=...&bmi2=...`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineCatalogEntry {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub bmi2: bool,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default, rename = "downloadLink", alias = "download_link")]
    pub download_link: Option<String>,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub elo: Option<u32>,
    #[serde(default, rename = "downloadSize", alias = "download_size")]
    pub download_size: Option<u64>,
}

/// Failure while fetching a catalog or installing an entry.
#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    #[error(transparent)]
    Accounts(#[from] AccountsError),

    #[error("A file already exists at {}", .0.display())]
    TargetExists(PathBuf),

    #[error("Download link is missing")]
    MissingDownloadLink,

    #[error("Invalid engine path: {0}")]
    InvalidEnginePath(String),

    #[error("Downloaded archive did not contain {0}")]
    MissingBinary(String),
}

impl From<HttpError> for CatalogError {
    fn from(value: HttpError) -> Self {
        Self::Accounts(AccountsError::from(value))
    }
}

impl From<std::io::Error> for CatalogError {
    fn from(value: std::io::Error) -> Self {
        Self::Accounts(AccountsError::from(value))
    }
}

impl From<serde_json::Error> for CatalogError {
    fn from(value: serde_json::Error) -> Self {
        Self::Accounts(AccountsError::from(value))
    }
}

/// Platform name in the exact form sent by `@tauri-apps/plugin-os`
/// (`platform()` in `src/hooks/usePlatform.ts`).
pub fn platform_os() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "windows"
    }
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(target_os = "linux")]
    {
        "linux"
    }
    #[cfg(target_os = "ios")]
    {
        "ios"
    }
    #[cfg(target_os = "android")]
    {
        "android"
    }
    #[cfg(target_os = "freebsd")]
    {
        "freebsd"
    }
    #[cfg(target_os = "dragonfly")]
    {
        "dragonfly"
    }
    #[cfg(target_os = "netbsd")]
    {
        "netbsd"
    }
    #[cfg(target_os = "openbsd")]
    {
        "openbsd"
    }
    #[cfg(target_os = "solaris")]
    {
        "solaris"
    }
    #[cfg(target_os = "illumos")]
    {
        "illumos"
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "linux",
        target_os = "ios",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "solaris",
        target_os = "illumos",
    )))]
    {
        "unknown"
    }
}

/// Mirrors Tauri's `is_bmi2_compatible`: true only on x86/x86_64 CPUs with
/// the BMI2 instruction set, false everywhere else.
pub fn is_bmi2_compatible() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        is_x86_feature_detected!("bmi2")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        false
    }
}

pub fn engine_catalog_url(os: &str, bmi2: bool) -> String {
    format!("{ENGINE_CATALOG_BASE_URL}?os={os}&bmi2={bmi2}")
}

async fn get_json<T: serde::de::DeserializeOwned>(
    http: &dyn HttpClient,
    url: &str,
    cancel: &CancelToken,
) -> Result<T, AccountsError> {
    cancel.check()?;
    let response = http.send(HttpRequest::get(url), cancel).await?;
    if !(200..300).contains(&response.status) {
        return Err(AccountsError::Http(HttpError::Status {
            status: response.status,
            url: response.url,
        }));
    }
    Ok(serde_json::from_slice(&response.body)?)
}

/// Fetches the puzzle catalog (`getDefaultPuzzleDatabases`).
pub async fn fetch_puzzle_catalog(
    http: &dyn HttpClient,
    cancel: &CancelToken,
) -> Result<Vec<PuzzleCatalogEntry>, AccountsError> {
    get_json(http, PUZZLE_CATALOG_URL, cancel).await
}

/// Fetches the database catalog (`useDefaultDatabases`).
pub async fn fetch_database_catalog(
    http: &dyn HttpClient,
    cancel: &CancelToken,
) -> Result<Vec<DatabaseCatalogEntry>, AccountsError> {
    get_json(http, DATABASE_CATALOG_URL, cancel).await
}

/// Fetches the engine catalog for `os` and `bmi2`, then applies the same
/// client-side `os`/`bmi2` filter as `useDefaultEngines`.
pub async fn fetch_engine_catalog(
    http: &dyn HttpClient,
    os: &str,
    bmi2: bool,
    cancel: &CancelToken,
) -> Result<Vec<EngineCatalogEntry>, AccountsError> {
    let url = engine_catalog_url(os, bmi2);
    let entries: Vec<EngineCatalogEntry> = get_json(http, &url, cancel).await?;
    Ok(entries
        .into_iter()
        .filter(|entry| entry.os == os && entry.bmi2 == bmi2)
        .collect())
}

fn sanitize_file_stem(title: &str) -> String {
    let cleaned: String = title
        .chars()
        .map(|ch| {
            // Path separators, Windows drive/stream colons and characters
            // Windows forbids in file names.
            if matches!(ch, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*') || ch.is_control()
            {
                '_'
            } else {
                ch
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "download".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn puzzle_target_path(puzzles_dir: &Path, title: &str) -> PathBuf {
    puzzles_dir.join(format!("{}.duckdb", sanitize_file_stem(title)))
}

pub fn database_target_path(databases_dir: &Path, title: &str) -> PathBuf {
    databases_dir.join(format!("{}.duckdb", sanitize_file_stem(title)))
}

/// Resolves the catalog's `path` relative to the engines directory using the
/// same `/` splitting as React's `join(enginesDir, ...engine.path.split("/"))`.
/// Rejects absolute or parent-traversing paths.
pub fn engine_binary_path(engines_dir: &Path, relative: &str) -> Option<PathBuf> {
    if relative.is_empty() || relative.starts_with('/') || relative.starts_with('\\') {
        return None;
    }
    let mut path = engines_dir.to_path_buf();
    for component in relative.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return None;
        }
        // A backslash or a colon (`C:x`) would escape the engines directory
        // on Windows.
        if component.contains(['\\', ':']) {
            return None;
        }
        path.push(component);
    }
    Some(path)
}

pub fn engine_binary_exists(engines_dir: &Path, entry: &EngineCatalogEntry) -> bool {
    engine_binary_path(engines_dir, &entry.path).is_some_and(|path| path.exists())
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_path(dir: &Path, kind: &str) -> PathBuf {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    loop {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(".ec-{kind}-{pid}-{nanos}-{counter}.tmp"));
        if std::fs::symlink_metadata(&path).is_err() {
            return path;
        }
    }
}

struct TempFileGuard {
    path: PathBuf,
    cleanup: bool,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

struct TempDirGuard {
    path: PathBuf,
    cleanup: bool,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn create_temp_file(
    dir: &Path,
    kind: &str,
) -> Result<(TempFileGuard, tokio::fs::File), CatalogError> {
    std::fs::create_dir_all(dir)?;
    loop {
        let path = unique_temp_path(dir, kind);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => {
                let guard = TempFileGuard {
                    path: path.clone(),
                    cleanup: true,
                };
                let file = tokio::fs::File::from_std(file);
                return Ok((guard, file));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

fn create_temp_dir(parent: &Path, kind: &str) -> Result<TempDirGuard, CatalogError> {
    std::fs::create_dir_all(parent)?;
    loop {
        let path = unique_temp_path(parent, kind);
        match std::fs::create_dir(&path) {
            Ok(()) => {
                return Ok(TempDirGuard {
                    path,
                    cleanup: true,
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

async fn download_to_temp(
    http: &dyn HttpClient,
    id: &str,
    url: &str,
    dir: &Path,
    progress: &dyn ProgressSink,
    log: &dyn LogSink,
    cancel: &CancelToken,
) -> Result<TempFileGuard, CatalogError> {
    cancel.check()?;
    log.info(&format!("Downloading file from {url}"));
    let mut stream = http.stream(HttpRequest::get(url), cancel).await?;
    if !(200..300).contains(&stream.status) {
        return Err(CatalogError::Accounts(AccountsError::Http(
            HttpError::Status {
                status: stream.status,
                url: stream.url,
            },
        )));
    }
    let total_size = stream.content_length;
    let (temp, mut file) = create_temp_file(dir, "download")?;
    let mut downloaded: u64 = 0;
    loop {
        let next = tokio::select! {
            item = stream.body.next() => item,
            _ = cancel.cancelled() => return Err(CatalogError::Accounts(AccountsError::Cancelled)),
        };
        let Some(item) = next else {
            break;
        };
        let chunk = item?;
        if cancel.is_cancelled() {
            return Err(CatalogError::Accounts(AccountsError::Cancelled));
        }
        file.write_all(&chunk).await?;
        downloaded += chunk.len() as u64;
        if let Some(total_size) = total_size {
            let pct = if total_size > 0 {
                ((downloaded as f64 / total_size as f64) * 100.0).min(100.0)
            } else {
                100.0
            };
            progress.emit(ProgressEvent {
                id: id.to_string(),
                progress: pct,
                finished: false,
            });
        }
    }
    file.flush().await?;
    drop(file);
    if total_size.is_none() {
        progress.emit(ProgressEvent {
            id: id.to_string(),
            progress: 100.0,
            finished: false,
        });
    }
    log.info(&format!(
        "Downloaded file to temporary path {}",
        temp.path.display()
    ));
    Ok(temp)
}

fn finish_progress(id: &str, progress: &dyn ProgressSink) {
    progress.emit(ProgressEvent {
        id: id.to_string(),
        progress: 100.0,
        finished: true,
    });
}

fn ensure_target_missing(target: &Path) -> Result<(), CatalogError> {
    if std::fs::symlink_metadata(target).is_ok() {
        return Err(CatalogError::TargetExists(target.to_path_buf()));
    }
    Ok(())
}

async fn install_file(
    http: &dyn HttpClient,
    id: &str,
    url: &str,
    target: &Path,
    progress: &dyn ProgressSink,
    log: &dyn LogSink,
    cancel: &CancelToken,
) -> Result<PathBuf, CatalogError> {
    ensure_target_missing(target)?;
    let dir = target
        .parent()
        .ok_or_else(|| CatalogError::Accounts(AccountsError::InvalidUrl(url.to_string())))?;
    let mut temp = download_to_temp(http, id, url, dir, progress, log, cancel).await?;
    cancel.check()?;
    ensure_target_missing(target)?;
    std::fs::rename(&temp.path, target)?;
    temp.cleanup = false;
    finish_progress(id, progress);
    Ok(target.to_path_buf())
}

/// Downloads a puzzle catalog entry to `<puzzles_dir>/<title>.duckdb`.
pub async fn install_puzzle(
    http: &dyn HttpClient,
    id: &str,
    entry: &PuzzleCatalogEntry,
    puzzles_dir: &Path,
    progress: &dyn ProgressSink,
    log: &dyn LogSink,
    cancel: &CancelToken,
) -> Result<PathBuf, CatalogError> {
    let link = entry
        .download_link
        .as_deref()
        .ok_or(CatalogError::MissingDownloadLink)?;
    let target = puzzle_target_path(puzzles_dir, &entry.title);
    install_file(http, id, link, &target, progress, log, cancel).await
}

/// Downloads a database catalog entry to `<databases_dir>/<title>.duckdb`.
pub async fn install_database(
    http: &dyn HttpClient,
    id: &str,
    entry: &DatabaseCatalogEntry,
    databases_dir: &Path,
    progress: &dyn ProgressSink,
    log: &dyn LogSink,
    cancel: &CancelToken,
) -> Result<PathBuf, CatalogError> {
    let link = entry
        .download_link
        .as_deref()
        .ok_or(CatalogError::MissingDownloadLink)?;
    let target = database_target_path(databases_dir, &entry.title);
    install_file(http, id, link, &target, progress, log, cancel).await
}

fn url_file_name(url: &str) -> Option<String> {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let name = path.rsplit('/').next()?;
    if name.is_empty() || name == "." || name == ".." || name.contains(['\\', ':']) {
        None
    } else {
        Some(name.to_string())
    }
}

fn set_executable(path: &Path) -> Result<(), CatalogError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(path)?;
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(path, permissions)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn entry_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn preflight_merge(source: &Path, destination: &Path) -> Result<(), CatalogError> {
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let target = destination.join(entry.file_name());
        if file_type.is_dir() {
            if entry_exists(&target) {
                if !target.is_dir() {
                    return Err(CatalogError::TargetExists(target));
                }
                preflight_merge(&entry.path(), &target)?;
            }
        } else if entry_exists(&target) {
            return Err(CatalogError::TargetExists(target));
        }
    }
    Ok(())
}

fn merge_directory(source: &Path, destination: &Path) -> Result<(), CatalogError> {
    std::fs::create_dir_all(destination)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let target = destination.join(entry.file_name());
        if file_type.is_dir() {
            merge_directory(&entry.path(), &target)?;
        } else {
            if entry_exists(&target) {
                return Err(CatalogError::TargetExists(target));
            }
            std::fs::rename(entry.path(), target)?;
        }
    }
    Ok(())
}

/// Installs an engine catalog entry into `engines_dir`.
///
/// Archives (`.zip`, `.tar`, `.tar.gz`) are downloaded to a temporary file and
/// extracted into a temporary directory first; archive contents are moved into
/// `engines_dir` only when no destination file exists. Plain downloads are
/// written to a temporary file and renamed to the URL's file name. The binary
/// at `engines_dir.join(entry.path)` is made executable (mode 0755 on Unix)
/// and returned, matching the Tauri `download_file` + `set_file_as_executable`
/// + `join(enginesDir, ...engine.path.split("/"))` flow.
pub async fn install_engine(
    http: &dyn HttpClient,
    id: &str,
    entry: &EngineCatalogEntry,
    engines_dir: &Path,
    progress: &dyn ProgressSink,
    log: &dyn LogSink,
    cancel: &CancelToken,
) -> Result<PathBuf, CatalogError> {
    let link = entry
        .download_link
        .as_deref()
        .ok_or(CatalogError::MissingDownloadLink)?;
    let binary_path = engine_binary_path(engines_dir, &entry.path)
        .ok_or_else(|| CatalogError::InvalidEnginePath(entry.path.clone()))?;
    std::fs::create_dir_all(engines_dir)?;
    ensure_target_missing(&binary_path)?;

    if is_archive_url(link) {
        let mut archive =
            download_to_temp(http, id, link, engines_dir, progress, log, cancel).await?;
        cancel.check()?;
        let staging = create_temp_dir(engines_dir, "extract")?;
        extract_archive_file(link, &archive.path, &staging.path)
            .await
            .map_err(CatalogError::Accounts)?;
        let _ = std::fs::remove_file(&archive.path);
        archive.cleanup = false;
        cancel.check()?;
        preflight_merge(&staging.path, engines_dir)?;
        merge_directory(&staging.path, engines_dir)?;
        drop(staging);
        if !binary_path.is_file() {
            return Err(CatalogError::MissingBinary(entry.path.clone()));
        }
        set_executable(&binary_path)?;
        finish_progress(id, progress);
        Ok(binary_path)
    } else {
        let filename = url_file_name(link)
            .ok_or_else(|| CatalogError::Accounts(AccountsError::InvalidUrl(link.to_string())))?;
        let target = engines_dir.join(filename);
        ensure_target_missing(&target)?;
        let mut temp = download_to_temp(http, id, link, engines_dir, progress, log, cancel).await?;
        cancel.check()?;
        ensure_target_missing(&target)?;
        std::fs::rename(&temp.path, &target)?;
        temp.cleanup = false;
        if !binary_path.is_file() {
            return Err(CatalogError::MissingBinary(entry.path.clone()));
        }
        set_executable(&binary_path)?;
        finish_progress(id, progress);
        Ok(binary_path)
    }
}

/// Clonable catalog client applying the same [`NetworkPolicy`] wrapper as
/// [`crate::AccountsService`]. Construct with `NetworkPolicy::none()` in tests.
#[derive(Clone)]
pub struct CatalogClient {
    http: Arc<dyn HttpClient>,
}

impl std::fmt::Debug for CatalogClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CatalogClient").finish_non_exhaustive()
    }
}

impl CatalogClient {
    pub fn new(http: Arc<dyn HttpClient>, policy: NetworkPolicy) -> Self {
        let http: Arc<dyn HttpClient> = Arc::new(NetworkClient::with_policy(http, policy));
        Self { http }
    }

    /// Uses the client as-is (already wrapped or a mock).
    pub fn from_http(http: Arc<dyn HttpClient>) -> Self {
        Self { http }
    }

    pub async fn fetch_puzzles(
        &self,
        cancel: &CancelToken,
    ) -> Result<Vec<PuzzleCatalogEntry>, AccountsError> {
        fetch_puzzle_catalog(&*self.http, cancel).await
    }

    pub async fn fetch_databases(
        &self,
        cancel: &CancelToken,
    ) -> Result<Vec<DatabaseCatalogEntry>, AccountsError> {
        fetch_database_catalog(&*self.http, cancel).await
    }

    pub async fn fetch_engines(
        &self,
        os: &str,
        bmi2: bool,
        cancel: &CancelToken,
    ) -> Result<Vec<EngineCatalogEntry>, AccountsError> {
        fetch_engine_catalog(&*self.http, os, bmi2, cancel).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn install_puzzle(
        &self,
        id: &str,
        entry: &PuzzleCatalogEntry,
        puzzles_dir: &Path,
        progress: &dyn ProgressSink,
        log: &dyn LogSink,
        cancel: &CancelToken,
    ) -> Result<PathBuf, CatalogError> {
        install_puzzle(&*self.http, id, entry, puzzles_dir, progress, log, cancel).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn install_database(
        &self,
        id: &str,
        entry: &DatabaseCatalogEntry,
        databases_dir: &Path,
        progress: &dyn ProgressSink,
        log: &dyn LogSink,
        cancel: &CancelToken,
    ) -> Result<PathBuf, CatalogError> {
        install_database(&*self.http, id, entry, databases_dir, progress, log, cancel).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn install_engine(
        &self,
        id: &str,
        entry: &EngineCatalogEntry,
        engines_dir: &Path,
        progress: &dyn ProgressSink,
        log: &dyn LogSink,
        cancel: &CancelToken,
    ) -> Result<PathBuf, CatalogError> {
        install_engine(&*self.http, id, entry, engines_dir, progress, log, cancel).await
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn catalog_names_cannot_escape_the_target_directory() {
        let dir = std::path::Path::new("engines");
        assert_eq!(super::engine_binary_path(dir, "C:evil"), None);
        assert_eq!(super::engine_binary_path(dir, "a/../b"), None);
        assert_eq!(super::engine_binary_path(dir, "a\\b"), None);
        assert_eq!(
            super::engine_binary_path(dir, "stockfish/sf"),
            Some(dir.join("stockfish").join("sf"))
        );
        assert_eq!(super::url_file_name("https://x/a/.."), None);
        assert_eq!(super::url_file_name("https://x/a\\..\\b"), None);
        assert_eq!(super::url_file_name("https://x/C:sf.exe"), None);
        assert_eq!(
            super::url_file_name("https://x/sf.zip?v=1").as_deref(),
            Some("sf.zip")
        );
        let target = super::puzzle_target_path(std::path::Path::new("p"), "C:Lichess|puz?");
        assert_eq!(
            target,
            std::path::Path::new("p").join("C_Lichess_puz_.duckdb")
        );
    }
}

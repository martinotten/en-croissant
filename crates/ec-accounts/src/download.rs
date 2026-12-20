//! Streaming file download ported from `download_file` in
//! `src-tauri/src/fs.rs`, with cancellation, progress events and archive
//! extraction (`.zip`, `.tar`, `.tar.gz`).

use std::io::{Cursor, Read, Seek};
use std::path::Path;

use flate2::read::GzDecoder;
use futures_util::StreamExt;

use crate::cancel::CancelToken;
use crate::error::{AccountsError, HttpError};
use crate::http::{HttpClient, HttpRequest};
use crate::ports::{LogSink, ProgressEvent, ProgressSink};
use crate::secret::AccessToken;

#[derive(Debug, PartialEq, Eq)]
enum ArchiveKind {
    Zip,
    Tar,
    TarGz,
}

fn archive_kind(url: &str) -> Option<ArchiveKind> {
    let path = url.split(['?', '#']).next().unwrap_or(url);

    if path.ends_with(".tar.gz") {
        Some(ArchiveKind::TarGz)
    } else if path.ends_with(".zip") {
        Some(ArchiveKind::Zip)
    } else if path.ends_with(".tar") {
        Some(ArchiveKind::Tar)
    } else {
        None
    }
}

fn unpack_tar_gz(path: &Path, file: Vec<u8>) -> Result<(), AccountsError> {
    let decoder = GzDecoder::new(Cursor::new(file));
    let mut archive = tar::Archive::new(decoder);
    archive.unpack(path)?;
    Ok(())
}

/// Whether `url` points at an archive that [`download_file`] extracts instead
/// of writing as a plain file.
pub fn is_archive_url(url: &str) -> bool {
    archive_kind(url).is_some()
}

fn unzip_reader<R: Read + Seek>(path: &Path, reader: R) -> Result<(), AccountsError> {
    let mut archive = zip::ZipArchive::new(reader)?;
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        let outpath = path.join(file.mangled_name()?);
        if file.name()?.ends_with('/') {
            std::fs::create_dir_all(&outpath)?;
        } else {
            if let Some(parent) = outpath.parent() {
                if !parent.exists() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let mut outfile = std::fs::File::create(&outpath)?;
            std::io::copy(&mut file, &mut outfile)?;
        }
    }
    Ok(())
}

pub async fn unzip_file(path: &Path, file: Vec<u8>) -> Result<(), AccountsError> {
    unzip_reader(path, Cursor::new(file))
}

/// Extracts an already-downloaded archive file into `dest`. Used by catalog
/// installs, which download to a temporary file before extracting.
pub async fn extract_archive_file(
    url: &str,
    archive_path: &Path,
    dest: &Path,
) -> Result<(), AccountsError> {
    match archive_kind(url) {
        Some(ArchiveKind::Zip) => {
            let file = std::fs::File::open(archive_path)?;
            unzip_reader(dest, file)
        }
        Some(ArchiveKind::Tar) => {
            let file = std::fs::File::open(archive_path)?;
            let mut archive = tar::Archive::new(file);
            archive.unpack(dest)?;
            Ok(())
        }
        Some(ArchiveKind::TarGz) => {
            let file = std::fs::File::open(archive_path)?;
            let decoder = GzDecoder::new(file);
            let mut archive = tar::Archive::new(decoder);
            archive.unpack(dest)?;
            Ok(())
        }
        None => Err(AccountsError::InvalidUrl(format!(
            "not an archive URL: {url}"
        ))),
    }
}

/// Downloads `url` to `path` (or unpacks an archive into `path`), emitting
/// progress events under `id`. Mirrors the Tauri `download_file` command:
/// optional Bearer token, optional expected total size, and finalize progress
/// to 100%.
#[allow(clippy::too_many_arguments)]
pub async fn download_file(
    http: &dyn HttpClient,
    id: &str,
    url: &str,
    path: &Path,
    token: Option<&AccessToken>,
    finalize: bool,
    total_size: Option<u64>,
    progress: &dyn ProgressSink,
    log: &dyn LogSink,
    cancel: &CancelToken,
) -> Result<(), AccountsError> {
    cancel.check()?;
    log.info(&format!("Downloading file from {url}"));
    let mut request = HttpRequest::get(url);
    if let Some(token) = token {
        request = request.bearer(token);
    }
    let mut stream = http.stream(request, cancel).await?;
    if !(200..300).contains(&stream.status) {
        return Err(AccountsError::Http(HttpError::Status {
            status: stream.status,
            url: stream.url,
        }));
    }
    let total_size = total_size.or(stream.content_length);

    let mut file: Vec<u8> = Vec::new();
    let mut downloaded: u64 = 0;
    loop {
        let next = tokio::select! {
            item = stream.body.next() => item,
            _ = cancel.cancelled() => return Err(AccountsError::Cancelled),
        };
        let Some(item) = next else {
            break;
        };
        let chunk = item?;
        file.extend_from_slice(&chunk);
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

    log.info(&format!("Downloaded file to {}", path.display()));

    match archive_kind(url) {
        Some(ArchiveKind::Zip) => unzip_file(path, file).await?,
        Some(ArchiveKind::Tar) => {
            let mut archive = tar::Archive::new(Cursor::new(file));
            archive.unpack(path)?;
        }
        Some(ArchiveKind::TarGz) => unpack_tar_gz(path, file)?,
        None => tokio::fs::write(path, file).await?,
    }

    if finalize {
        progress.emit(ProgressEvent {
            id: id.to_string(),
            progress: 100.0,
            finished: true,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_kind_detects_tar_gz() {
        assert_eq!(
            archive_kind("https://example.com/file.tar.gz"),
            Some(ArchiveKind::TarGz)
        );
    }

    #[test]
    fn archive_kind_detects_zip() {
        assert_eq!(
            archive_kind("https://example.com/file.zip"),
            Some(ArchiveKind::Zip)
        );
    }

    #[test]
    fn archive_kind_detects_tar() {
        assert_eq!(
            archive_kind("https://example.com/file.tar"),
            Some(ArchiveKind::Tar)
        );
    }

    #[test]
    fn archive_kind_returns_none_for_plain_file() {
        assert_eq!(archive_kind("https://example.com/file.txt"), None);
    }

    #[test]
    fn archive_kind_ignores_query_string() {
        assert_eq!(
            archive_kind("https://example.com/file.zip?token=abc"),
            Some(ArchiveKind::Zip)
        );
        assert_eq!(
            archive_kind("https://example.com/file.tar.gz#frag"),
            Some(ArchiveKind::TarGz)
        );
    }
}

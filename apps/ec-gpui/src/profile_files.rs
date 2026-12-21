//! Shared safe file helpers for native profile stores.
//!
//! Profile JSON stores are small regular files inside the per-channel profile
//! directory. Writes use a same-directory temporary file, `sync_all`, rename
//! and (on Unix) a directory fsync; symlinks and non-regular targets are
//! rejected instead of replaced. Missing files read as defaults.

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fs;
use std::io::Write;
use std::path::Path;

fn check_target(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "refusing to replace {}: symbolic link",
                    path.display()
                ));
            }
            if !metadata.file_type().is_file() {
                return Err(format!(
                    "refusing to replace {}: not a regular file",
                    path.display()
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    Ok(())
}

pub(crate) fn atomic_write(dir: &Path, path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().unwrap_or(dir);
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    check_target(path)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".ec-gpui-profile-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|error| error.to_string())?;
    temporary
        .write_all(bytes)
        .map_err(|error| error.to_string())?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|error| error.to_string())?;
    temporary.persist(path).map_err(|error| {
        format!(
            "failed to atomically replace {}: {}",
            path.display(),
            error.error
        )
    })?;
    #[cfg(unix)]
    if let Ok(directory) = fs::File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

pub(crate) fn json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(crate) fn read_optional_json<T: DeserializeOwned + Default>(path: &Path) -> Result<T, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "refusing to read {}: symbolic link",
                    path.display()
                ));
            }
            if !metadata.file_type().is_file() {
                return Err(format!(
                    "refusing to read {}: not a regular file",
                    path.display()
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(error) => return Err(error.to_string()),
    }
    let bytes = fs::read(path).map_err(|error| error.to_string())?;
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("failed to parse {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_reads_default_and_writes_are_atomic_and_pretty() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nested/store.json");
        let missing: Vec<String> = read_optional_json(&path).unwrap();
        assert!(missing.is_empty());
        let bytes = json_bytes(&vec!["a".to_string()]).unwrap();
        atomic_write(root.path(), &path, &bytes).unwrap();
        let loaded: Vec<String> = read_optional_json(&path).unwrap();
        assert_eq!(loaded, vec!["a"]);
        assert_eq!(fs::read_to_string(&path).unwrap(), "[\n  \"a\"\n]\n");
    }
}

//! Test helper shared by the unit tests and the integration tests.
#![cfg(unix)]

use std::path::{Path, PathBuf};

/// Writes an executable script.
///
/// A child process does the writing. If this process opened the file itself, a
/// process started by a parallel test could inherit the open handle, and running
/// the script would fail with "Text file busy" (ETXTBSY) on Linux.
pub fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let path = dir.join(name);
    let mut writer = Command::new("/bin/sh")
        .args(["-c", r#"cat > "$0" && chmod 755 "$0""#])
        .arg(&path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // Dropping the handle ends the script's input.
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    assert!(writer.wait().unwrap().success());
    path
}

//! CLI, `file://` URL, deep-link and forwarded-launch parsing.
//!
//! Linux desktop files launch the app with `%U`, so `file://` URLs arrive as
//! arguments; Windows registers `%1` for `.pgn` files and URL schemes. The
//! Tauri app's `encroissant://import?url=<game URL>` handler is mirrored with
//! the preview scheme `encroissant-preview://` (and the legacy `encroissant://`
//! spelling for the eventual identifier switch).

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

pub(crate) const DEEP_LINK_SCHEMES: &[&str] = crate::brand::DEEP_LINK_SCHEMES;
const MAX_URL_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LaunchAction {
    /// Open a local file (plain path or decoded `file://` URL).
    OpenFile(PathBuf),
    /// Fetch and open a game from a supported Lichess/Chess.com URL.
    ImportUrl(String),
    /// Invalid or unsupported argument/deep link; shown in the status line.
    Error(String),
}

/// Raw launch work queued by platform open-URL callbacks and the single
/// instance listener. The workspace drains it on its foreground task.
#[derive(Debug)]
pub(crate) enum RawLaunch {
    Args { cwd: PathBuf, args: Vec<OsString> },
    Urls(Vec<String>),
}

#[derive(Clone, Default)]
pub(crate) struct LaunchInbox {
    items: Arc<Mutex<Vec<RawLaunch>>>,
}

impl LaunchInbox {
    pub(crate) fn push(&self, item: RawLaunch) {
        if let Ok(mut items) = self.items.lock() {
            items.push(item);
        }
    }

    pub(crate) fn drain(&self) -> Vec<RawLaunch> {
        self.items
            .lock()
            .map(|mut items| std::mem::take(&mut *items))
            .unwrap_or_default()
    }
}

/// Parses process arguments (without argv[0]) into open/import actions.
///
/// `--` forces all following arguments to be treated as plain paths. Other
/// dash-prefixed arguments are ignored, matching Tauri's CLI file parsing.
pub(crate) fn parse_launch_args(args: &[OsString], cwd: &Path) -> Vec<LaunchAction> {
    let mut actions = Vec::new();
    let mut options_done = false;
    for arg in args {
        if !options_done && arg == OsStr::new("--") {
            options_done = true;
            continue;
        }
        let text = arg.to_string_lossy();
        if !options_done {
            if text.starts_with('-') {
                continue;
            }
            if let Some(action) = parse_url_argument(&text, cwd) {
                actions.push(action);
                continue;
            }
        }
        match path_from_os_arg(arg, cwd) {
            Ok(path) => actions.push(LaunchAction::OpenFile(path)),
            Err(error) => actions.push(LaunchAction::Error(error)),
        }
    }
    actions
}

/// Parses URLs delivered by the platform (`on_open_urls`): `file:` URLs open
/// files and our deep-link schemes import games.
pub(crate) fn parse_urls(urls: &[String]) -> Vec<LaunchAction> {
    let mut actions = Vec::new();
    for url in urls {
        match parse_url_argument(url, Path::new("")) {
            Some(action) => actions.push(action),
            None => actions.push(LaunchAction::Error(format!("Unsupported URL: {url}"))),
        }
    }
    actions
}

/// Returns `Some` for URL arguments we recognize. Non-URL arguments return
/// `None` so the caller can treat them as plain paths.
fn parse_url_argument(text: &str, _cwd: &Path) -> Option<LaunchAction> {
    if text.len() > MAX_URL_BYTES {
        if text.contains("://") {
            return Some(LaunchAction::Error("URL is too long".into()));
        }
        return None;
    }
    let lower = text.to_ascii_lowercase();
    if let Some(scheme) = DEEP_LINK_SCHEMES
        .iter()
        .find(|scheme| lower.starts_with(&format!("{scheme}://")))
    {
        return Some(match parse_deep_link(text, scheme) {
            Ok(Some(game_url)) => LaunchAction::ImportUrl(game_url),
            Ok(None) => LaunchAction::Error(format!("Unknown {scheme} link host")),
            Err(error) => LaunchAction::Error(error),
        });
    }
    if lower.starts_with("file://") {
        return Some(match parse_file_url(text) {
            Ok(path) => LaunchAction::OpenFile(path),
            Err(error) => LaunchAction::Error(error),
        });
    }
    None
}

fn path_from_os_arg(arg: &OsStr, cwd: &Path) -> Result<PathBuf, String> {
    if os_has_nul(arg) {
        return Err("Path contains NUL".into());
    }
    if arg.is_empty() {
        return Err("Path is empty".into());
    }
    let path = PathBuf::from(arg);
    if path.is_absolute() || cwd.as_os_str().is_empty() {
        Ok(path)
    } else {
        Ok(cwd.join(path))
    }
}

fn os_has_nul(value: &OsStr) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        value.as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        value.to_string_lossy().contains('\0')
    }
}

/// Parses `encroissant-preview://import?url=https%3A%2F%2F...`.
///
/// Mirrors the Tauri deep-link handler: only the `import` host is meaningful,
/// the `url` query parameter is required, and only HTTP(S) game URLs are
/// accepted. Other hosts are ignored (`Ok(None)`); other schemes are never
/// executed.
pub(crate) fn parse_deep_link(url: &str, scheme: &str) -> Result<Option<String>, String> {
    let prefix = format!("{scheme}://");
    if url.len() < prefix.len()
        || !url
            .as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
    {
        if url.len() > MAX_URL_BYTES {
            return Err("Deep link is too long".into());
        }
        return Ok(None);
    }
    if url.len() > MAX_URL_BYTES {
        return Err("Deep link is too long".into());
    }
    let rest = &url[prefix.len()..];
    let (authority, query) = match rest.split_once('?') {
        Some((authority, query)) => (authority, Some(query)),
        None => (rest, None),
    };
    let host = authority.trim_end_matches('/');
    // Strip an optional port/userinfo defensively; valid links have a bare
    // host. URL hosts are case-insensitive.
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = host.split(':').next().unwrap_or(host);
    if !host.eq_ignore_ascii_case("import") {
        return Ok(None);
    }
    let Some(query) = query else {
        return Err(format!(
            "No URL parameter provided in {}://import",
            crate::brand::LEGACY_DEEP_LINK_SCHEME
        ));
    };
    let mut game_url: Option<String> = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(decoded_key) = percent_decode_string(key) else {
            continue;
        };
        if decoded_key == "url" {
            let Some(decoded) = percent_decode_string(&value.replace('+', " ")) else {
                return Err("Invalid URL parameter in deep link".into());
            };
            game_url = Some(decoded);
            break;
        }
    }
    let Some(game_url) = game_url.filter(|url| !url.trim().is_empty()) else {
        return Err(format!(
            "No URL parameter provided in {}://import",
            crate::brand::LEGACY_DEEP_LINK_SCHEME
        ));
    };
    let lower = game_url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err("Deep link game URL must use http or https".into());
    }
    Ok(Some(game_url))
}

/// Decodes a `file://` URL to a local path. `windows` selects Windows drive
/// path handling (`file:///C:/...` -> `C:/...`); it is separate so the parsing
/// order is testable on every host.
pub(crate) fn parse_file_url(url: &str) -> Result<PathBuf, String> {
    parse_file_url_for(url, cfg!(target_os = "windows"))
}

pub(crate) fn parse_file_url_for(url: &str, windows: bool) -> Result<PathBuf, String> {
    let prefix = "file://";
    if url.len() < prefix.len()
        || !url
            .as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
    {
        return Err("Not a file URL".into());
    }
    let mut rest = &url[prefix.len()..];
    if let Some(index) = rest.find(['?', '#']) {
        rest = &rest[..index];
    }
    let (host, path) = if rest.starts_with('/') {
        ("", rest)
    } else {
        match rest.split_once('/') {
            Some((host, path)) => (host, path),
            None => (rest, ""),
        }
    };
    if !(host.is_empty() || host.eq_ignore_ascii_case("localhost")) {
        return Err(format!("file URL host `{host}` is not local"));
    }
    let mut path = if rest.starts_with('/') {
        path.to_string()
    } else if host.is_empty() && path.is_empty() {
        return Err("file URL has no path".into());
    } else {
        format!("/{path}")
    };
    if path.is_empty() || path == "/" {
        return Err("file URL has no path".into());
    }
    let bytes = percent_decode_bytes(&path)?;
    if bytes.contains(&0) {
        return Err("file URL path contains NUL".into());
    }
    if windows {
        // `file:///C:/Users/...` yields `/C:/Users/...`; drop the leading
        // slash before a drive letter and normalize separators for clarity.
        if bytes.len() >= 3
            && bytes[0] == b'/'
            && bytes[1].is_ascii_alphabetic()
            && bytes[2] == b':'
        {
            path = String::from_utf8(bytes[1..].to_vec())
                .map_err(|_| "file URL path is not UTF-8".to_string())?
                .replace('/', "\\");
            return Ok(PathBuf::from(path));
        }
        path = String::from_utf8(bytes).map_err(|_| "file URL path is not UTF-8".to_string())?;
        return Ok(PathBuf::from(path.replace('/', "\\")));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(PathBuf::from(OsString::from_vec(bytes)))
    }
    #[cfg(not(unix))]
    {
        let text =
            String::from_utf8(bytes).map_err(|_| "file URL path is not UTF-8".to_string())?;
        Ok(PathBuf::from(text))
    }
}

fn percent_decode_bytes(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err("truncated percent escape in URL".into());
            }
            let high = hex_value(bytes[index + 1])
                .ok_or_else(|| "invalid percent escape in URL".to_string())?;
            let low = hex_value(bytes[index + 2])
                .ok_or_else(|| "invalid percent escape in URL".to_string())?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    Ok(out)
}

fn percent_decode_string(text: &str) -> Option<String> {
    let bytes = percent_decode_bytes(text).ok()?;
    String::from_utf8(bytes).ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn encode_os(value: &OsStr) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        BASE64.encode(value.as_bytes())
    }
    #[cfg(not(unix))]
    {
        BASE64.encode(value.to_string_lossy().as_bytes())
    }
}

pub(crate) fn decode_os(encoded: &str) -> Result<OsString, String> {
    let bytes = BASE64
        .decode(encoded)
        .map_err(|_| "invalid base64 value".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(OsString::from_vec(bytes))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes)
            .map(OsString::from)
            .map_err(|_| "forwarded value is not UTF-8".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_plain_paths_and_double_dash() {
        let cwd = Path::new("/home/user");
        let actions = parse_launch_args(
            &strings(&[
                "games/a.pgn",
                "/tmp/b.pgn",
                "--",
                "-dash.pgn",
                "--flag",
                "c.pgn",
            ]),
            cwd,
        );
        assert_eq!(
            actions,
            vec![
                LaunchAction::OpenFile(PathBuf::from("/home/user/games/a.pgn")),
                LaunchAction::OpenFile(PathBuf::from("/tmp/b.pgn")),
                LaunchAction::OpenFile(PathBuf::from("/home/user/-dash.pgn")),
                LaunchAction::OpenFile(PathBuf::from("/home/user/--flag")),
                LaunchAction::OpenFile(PathBuf::from("/home/user/c.pgn")),
            ]
        );
        let ignored = parse_launch_args(&strings(&["--hidden", "-x"]), cwd);
        assert!(ignored.is_empty());
    }

    #[test]
    fn parses_file_urls_with_percent_escapes_and_localhost() {
        let actions = parse_launch_args(
            &strings(&[
                "file:///home/user/My%20Games/game%231.pgn",
                "FILE://localhost/tmp/a%2Bb.pgn",
            ]),
            Path::new("/"),
        );
        assert_eq!(
            actions,
            vec![
                LaunchAction::OpenFile(PathBuf::from("/home/user/My Games/game#1.pgn")),
                LaunchAction::OpenFile(PathBuf::from("/tmp/a+b.pgn")),
            ]
        );
        assert_eq!(
            parse_file_url_for("file:///C:/Users/Me/My%20Game.pgn", true).unwrap(),
            PathBuf::from("C:\\Users\\Me\\My Game.pgn")
        );
    }

    #[test]
    fn rejects_remote_or_malformed_file_urls() {
        assert!(parse_file_url("file://example.com/game.pgn").is_err());
        assert!(parse_file_url("file:///tmp/%ZZ.pgn").is_err());
        assert!(parse_file_url("file:///tmp/%2").is_err());
        assert!(parse_file_url("file:///tmp/a%00b.pgn").is_err());
        assert!(parse_file_url("file:///").is_err());
    }

    #[cfg(not(gpui_channel_stable))]
    #[test]
    fn parses_preview_and_legacy_import_deep_links() {
        let actions = parse_urls(&[
            "encroissant-preview://import?url=https%3A%2F%2Flichess.org%2Fabc123".into(),
            "encroissant://import?url=https://www.chess.com/game/live/1&ignored=1".into(),
        ]);
        assert_eq!(
            actions,
            vec![
                LaunchAction::ImportUrl("https://lichess.org/abc123".into()),
                LaunchAction::ImportUrl("https://www.chess.com/game/live/1".into()),
            ]
        );

        // Non-import hosts are ignored by the Tauri handler; we surface only
        // an error instead of importing or executing anything.
        let actions = parse_urls(&["encroissant-preview://settings".into()]);
        assert!(matches!(actions.as_slice(), [LaunchAction::Error(_)]));

        let missing = parse_urls(&["encroissant-preview://import".into()]);
        assert!(
            matches!(missing.as_slice(), [LaunchAction::Error(message)] if message.contains("No URL parameter"))
        );

        let bad_scheme =
            parse_urls(&["encroissant-preview://import?url=javascript%3Aalert(1)".into()]);
        assert!(
            matches!(bad_scheme.as_slice(), [LaunchAction::Error(message)] if message.contains("http"))
        );
    }

    #[cfg(gpui_channel_stable)]
    #[test]
    fn parses_stable_import_deep_links() {
        let scheme = crate::brand::DEEP_LINK_SCHEMES[0];
        let actions = parse_urls(&[
            format!("{scheme}://import?url=https%3A%2F%2Flichess.org%2Fabc123"),
            format!("{scheme}://import?url=https://www.chess.com/game/live/1&ignored=1"),
        ]);
        assert_eq!(
            actions,
            vec![
                LaunchAction::ImportUrl("https://lichess.org/abc123".into()),
                LaunchAction::ImportUrl("https://www.chess.com/game/live/1".into()),
            ]
        );
        let actions = parse_urls(&[format!("{scheme}://settings")]);
        assert!(matches!(actions.as_slice(), [LaunchAction::Error(_)]));
        let missing = parse_urls(&[format!("{scheme}://import")]);
        assert!(
            matches!(missing.as_slice(), [LaunchAction::Error(message)] if message.contains("No URL parameter"))
        );
        let bad_scheme = parse_urls(&[format!("{scheme}://import?url=javascript%3Aalert(1)")]);
        assert!(
            matches!(bad_scheme.as_slice(), [LaunchAction::Error(message)] if message.contains("http"))
        );
        // The preview and Tauri schemes are not registered in the stable channel.
        for foreign in ["encroissant-preview", "encroissant"] {
            assert_ne!(scheme, foreign);
            let actions = parse_urls(&[format!(
                "{foreign}://import?url=https%3A%2F%2Flichess.org%2Fabc"
            )]);
            assert!(matches!(actions.as_slice(), [LaunchAction::Error(_)]));
        }
    }

    #[test]
    fn base64_os_roundtrip() {
        let values = ["plain", "with space", "unicode-♟"];
        for value in values {
            let os = OsStr::new(value);
            let encoded = encode_os(os);
            assert_eq!(decode_os(&encoded).unwrap(), OsString::from(value));
        }
        assert!(decode_os("not base64!").is_err());
    }
}

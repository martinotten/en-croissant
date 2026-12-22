//! Single-instance forwarding over a loopback TCP socket with a random token.
//!
//! A second launch sends its arguments and working directory to the running
//! instance and exits. The endpoint (port + token) lives in the GPUI profile
//! directory (`instance.json`, mode 0600 on Unix inside a private directory);
//! requests with a wrong token, malformed JSON, oversized payloads or invalid
//! argument counts/paths are rejected. Forwarded arguments only go through
//! the same path/URL parser as normal CLI arguments — nothing is executed.

use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::launch::{LaunchInbox, RawLaunch, decode_os, encode_os};

const ENDPOINT_FILE: &str = "instance.json";
const PROTOCOL_VERSION: u32 = 1;
const MAX_ENDPOINT_BYTES: usize = 4096;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_ARGS: usize = 128;
const MAX_ARG_BYTES: usize = 32 * 1024;
const MAX_CWD_BYTES: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_millis(750);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Endpoint {
    version: u32,
    port: u16,
    token: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct ForwardRequest {
    version: u32,
    token: String,
    cwd: String,
    args: Vec<String>,
}

fn random_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| format!("failed to generate instance token: {error}"))?;
    let mut token = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut token, "{byte:02x}");
    }
    Ok(token)
}

fn os_len(value: &std::ffi::OsStr) -> usize {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        value.as_bytes().len()
    }
    #[cfg(not(unix))]
    {
        value.to_string_lossy().len()
    }
}

fn os_has_nul(value: &std::ffi::OsStr) -> bool {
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

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|error| {
        format!(
            "failed to create instance directory {}: {error}",
            dir.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|error| {
            format!(
                "failed to protect instance directory {}: {error}",
                dir.display()
            )
        })?;
    }
    Ok(())
}

fn endpoint_path(dir: &Path) -> PathBuf {
    dir.join(ENDPOINT_FILE)
}

fn write_endpoint(dir: &Path, endpoint: &Endpoint) -> Result<(), String> {
    ensure_private_dir(dir)?;
    let path = endpoint_path(dir);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "refusing to replace instance endpoint {}: symbolic link",
                    path.display()
                ));
            }
            if !metadata.file_type().is_file() {
                return Err(format!(
                    "refusing to replace instance endpoint {}: not a regular file",
                    path.display()
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("failed to inspect instance endpoint: {error}")),
    }
    let mut bytes = serde_json::to_vec(endpoint)
        .map_err(|error| format!("failed to serialize instance endpoint: {error}"))?;
    bytes.push(b'\n');
    let mut temporary = tempfile::Builder::new()
        .prefix(".ec-gpui-instance-")
        .suffix(".tmp")
        .tempfile_in(dir)
        .map_err(|error| format!("failed to create temporary instance endpoint: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("failed to protect instance endpoint: {error}"))?;
    }
    temporary
        .write_all(&bytes)
        .map_err(|error| format!("failed to write instance endpoint: {error}"))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|error| format!("failed to sync instance endpoint: {error}"))?;
    temporary.persist(&path).map_err(|error| {
        format!(
            "failed to publish instance endpoint {}: {}",
            path.display(),
            error.error
        )
    })?;
    #[cfg(unix)]
    if let Ok(directory) = fs::File::open(dir) {
        let _ = directory.sync_all();
    }
    Ok(())
}

fn read_endpoint(dir: &Path) -> Result<Option<Endpoint>, String> {
    let path = endpoint_path(dir);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("failed to inspect instance endpoint: {error}")),
    };
    if metadata.file_type().is_symlink() {
        return Err("instance endpoint is a symbolic link".into());
    }
    if !metadata.file_type().is_file() {
        return Err("instance endpoint is not a regular file".into());
    }
    if metadata.len() > MAX_ENDPOINT_BYTES as u64 {
        return Err("instance endpoint is too large".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            return Err("instance endpoint is accessible by other users".into());
        }
    }
    #[cfg(unix)]
    if let Ok(dir_metadata) = fs::metadata(dir) {
        use std::os::unix::fs::MetadataExt;
        if dir_metadata.is_dir() && dir_metadata.mode() & 0o022 != 0 {
            return Err("instance directory is writable by other users".into());
        }
    }
    let bytes =
        fs::read(&path).map_err(|error| format!("failed to read instance endpoint: {error}"))?;
    if bytes.len() > MAX_ENDPOINT_BYTES {
        return Err("instance endpoint is too large".into());
    }
    let endpoint: Endpoint = serde_json::from_slice(&bytes)
        .map_err(|error| format!("failed to parse instance endpoint: {error}"))?;
    if endpoint.version != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported instance endpoint version {}",
            endpoint.version
        ));
    }
    if endpoint.port == 0
        || endpoint.token.len() < 32
        || endpoint.token.len() > 128
        || !endpoint.token.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("invalid instance endpoint".into());
    }
    Ok(Some(endpoint))
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn validate_cwd(cwd: &std::ffi::OsStr) -> Result<PathBuf, String> {
    if os_has_nul(cwd) || os_len(cwd) == 0 || os_len(cwd) > MAX_CWD_BYTES {
        return Err("invalid working directory".into());
    }
    let path = PathBuf::from(cwd);
    if !path.is_absolute() {
        return Err("working directory must be absolute".into());
    }
    Ok(path)
}

fn handle_connection(mut stream: TcpStream, token: &str, inbox: &LaunchInbox) {
    // macOS and Windows hand down the listener's non-blocking mode. Reading
    // before the request has arrived would then fail instead of waiting.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let mut bytes = Vec::new();
    {
        let mut limited = Read::by_ref(&mut stream).take((MAX_REQUEST_BYTES + 1) as u64);
        if limited.read_to_end(&mut bytes).is_err() || bytes.len() > MAX_REQUEST_BYTES {
            let _ = stream.write_all(b"err\n");
            return;
        }
    }
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    let Ok(request) = serde_json::from_slice::<ForwardRequest>(&bytes) else {
        let _ = stream.write_all(b"err\n");
        return;
    };
    if request.version != PROTOCOL_VERSION || !constant_time_eq(&request.token, token) {
        let _ = stream.write_all(b"err\n");
        return;
    }
    if request.args.len() > MAX_ARGS {
        let _ = stream.write_all(b"err\n");
        return;
    }
    let Ok(cwd_encoded) = decode_os(&request.cwd) else {
        let _ = stream.write_all(b"err\n");
        return;
    };
    let Ok(cwd) = validate_cwd(&cwd_encoded) else {
        let _ = stream.write_all(b"err\n");
        return;
    };
    let mut args = Vec::with_capacity(request.args.len());
    for encoded in &request.args {
        let Ok(arg) = decode_os(encoded) else {
            let _ = stream.write_all(b"err\n");
            return;
        };
        if os_has_nul(&arg) || os_len(&arg) > MAX_ARG_BYTES {
            let _ = stream.write_all(b"err\n");
            return;
        }
        args.push(arg);
    }
    inbox.push(RawLaunch::Args { cwd, args });
    let _ = stream.write_all(b"ok\n");
    let _ = stream.flush();
}

/// Listening side of the single-instance channel.
pub(crate) struct InstanceServer {
    endpoint_path: PathBuf,
    token: String,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl InstanceServer {
    /// Binds a loopback listener and publishes a private endpoint file.
    /// Forwarded launches are pushed into `inbox`.
    pub(crate) fn bind(profile_dir: &Path, inbox: LaunchInbox) -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|error| format!("failed to bind instance socket: {error}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("failed to configure instance socket: {error}"))?;
        let port = listener
            .local_addr()
            .map_err(|error| format!("failed to read instance socket address: {error}"))?
            .port();
        let token = random_token()?;
        write_endpoint(
            profile_dir,
            &Endpoint {
                version: PROTOCOL_VERSION,
                port,
                token: token.clone(),
            },
        )?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_shutdown = Arc::clone(&shutdown);
        let thread_token = token.clone();
        let thread_inbox = inbox.clone();
        let thread = std::thread::Builder::new()
            .name("ec-gpui-instance".into())
            .spawn(move || {
                while !thread_shutdown.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            handle_connection(stream, &thread_token, &thread_inbox);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(25));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(25)),
                    }
                }
            })
            .map_err(|error| format!("failed to start instance listener: {error}"))?;
        Ok(Self {
            endpoint_path: endpoint_path(profile_dir),
            token,
            shutdown,
            thread: Some(thread),
        })
    }
}

impl Drop for InstanceServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        // Remove only our own endpoint (not a newer instance's).
        if let Ok(Some(current)) = read_endpoint(
            self.endpoint_path
                .parent()
                .unwrap_or_else(|| Path::new(".")),
        ) && current.token == self.token
        {
            let _ = fs::remove_file(&self.endpoint_path);
        }
    }
}

/// Sends `args` to an already-running instance. Returns `Ok(true)` when the
/// running instance accepted the request, `Ok(false)` when no live instance
/// endpoint is reachable (the caller should become primary).
pub(crate) fn forward(
    profile_dir: &Path,
    args: &[std::ffi::OsString],
    cwd: &Path,
) -> Result<bool, String> {
    let Some(endpoint) = read_endpoint(profile_dir)? else {
        return Ok(false);
    };
    if args.len() > MAX_ARGS {
        return Err("too many forwarded arguments".into());
    }
    if os_has_nul(cwd.as_os_str()) || os_len(cwd.as_os_str()) == 0 {
        return Err("invalid working directory".into());
    }
    let mut encoded_args = Vec::with_capacity(args.len());
    for arg in args {
        if os_has_nul(arg) || os_len(arg) > MAX_ARG_BYTES {
            return Err("invalid forwarded argument".into());
        }
        encoded_args.push(encode_os(arg));
    }
    let request = ForwardRequest {
        version: PROTOCOL_VERSION,
        token: endpoint.token,
        cwd: encode_os(cwd.as_os_str()),
        args: encoded_args,
    };
    let mut bytes = serde_json::to_vec(&request)
        .map_err(|error| format!("failed to serialize forwarded launch: {error}"))?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err("forwarded launch is too large".into());
    }
    bytes.push(b'\n');
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, endpoint.port));
    let mut stream = match TcpStream::connect_timeout(&address, IO_TIMEOUT) {
        Ok(stream) => stream,
        Err(_) => return Ok(false),
    };
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    stream
        .write_all(&bytes)
        .map_err(|error| format!("failed to forward launch: {error}"))?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut response = [0u8; 16];
    let mut received = 0usize;
    loop {
        match stream.read(&mut response[received..]) {
            Ok(0) => break,
            Ok(count) => {
                received += count;
                if received >= response.len() {
                    break;
                }
            }
            Err(error) => return Err(format!("failed to read instance reply: {error}")),
        }
    }
    let reply = std::str::from_utf8(&response[..received]).unwrap_or("");
    if reply.starts_with("ok") {
        Ok(true)
    } else {
        Err("running instance rejected forwarded launch".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::time::Instant;

    fn wait_for_inbox(inbox: &LaunchInbox) -> Vec<RawLaunch> {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let items = inbox.drain();
            if !items.is_empty() {
                return items;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Vec::new()
    }

    #[test]
    fn forwards_args_between_two_in_process_instances() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("profile");
        let inbox = LaunchInbox::default();
        let server = InstanceServer::bind(&dir, inbox.clone()).unwrap();

        // Missing endpoint -> not forwarded.
        let other = root.path().join("no-endpoint");
        let work = root.path();
        assert!(!forward(&other, &[OsString::from("a.pgn")], work).unwrap());

        let sent = vec![
            OsString::from("--open"),
            OsString::from("games/a b.pgn"),
            OsString::from("kingfisher-chess-preview://import?url=https%3A%2F%2Flichess.org%2Fabc"),
        ];
        assert!(forward(&dir, &sent, work).unwrap());
        let items = wait_for_inbox(&inbox);
        assert_eq!(items.len(), 1);
        match &items[0] {
            RawLaunch::Args { cwd, args } => {
                assert_eq!(cwd, work);
                assert_eq!(args, &sent);
            }
            other => panic!("unexpected launch: {other:?}"),
        }

        // No duplicate copies are queued.
        assert!(inbox.drain().is_empty());

        // Dropping the server removes its endpoint, so a second forward now
        // falls through to becoming primary.
        drop(server);
        assert!(!dir.join(ENDPOINT_FILE).exists());
        assert!(!forward(&dir, &sent, work).unwrap());
    }

    #[test]
    fn waits_for_a_request_that_arrives_after_the_connection() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut stream = TcpStream::connect(address).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            let _ = stream.write_all(b"not a request\n");
            let _ = stream.shutdown(std::net::Shutdown::Write);
        });
        let (stream, _) = listener.accept().unwrap();
        // Linux does not inherit the mode, so set what the others hand down.
        stream.set_nonblocking(true).unwrap();
        let started = Instant::now();
        handle_connection(stream, "token", &LaunchInbox::default());
        assert!(started.elapsed() >= Duration::from_millis(50));
        client.join().unwrap();
    }

    #[test]
    fn endpoint_file_is_private_and_stale_port_is_not_claimed() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("profile");
        let inbox = LaunchInbox::default();
        let server = InstanceServer::bind(&dir, inbox.clone()).unwrap();
        let path = dir.join(ENDPOINT_FILE);
        let metadata = fs::metadata(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(metadata.mode() & 0o077, 0);
            assert_eq!(metadata.mode() & 0o777, 0o600);
            let dir_mode = fs::metadata(&dir).unwrap().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
        drop(server);

        // Stale endpoint pointing at a closed/discarded port.
        let _ = fs::create_dir_all(&dir);
        write_endpoint(
            &dir,
            &Endpoint {
                version: 1,
                port: 1,
                token: "a".repeat(64),
            },
        )
        .unwrap();
        assert!(!forward(&dir, &[OsString::from("x.pgn")], Path::new("/")).unwrap());
    }

    #[test]
    fn rejects_wrong_token_malformed_and_oversized_requests() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("profile");
        let inbox = LaunchInbox::default();
        let _server = InstanceServer::bind(&dir, inbox.clone()).unwrap();
        let endpoint = read_endpoint(&dir).unwrap().unwrap();

        fn send_raw(port: u16, bytes: Vec<u8>) -> std::io::Result<String> {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
            stream.write_all(&bytes)?;
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut reply = String::new();
            stream.read_to_string(&mut reply)?;
            Ok(reply)
        }

        let wrong = ForwardRequest {
            version: 1,
            token: "b".repeat(64),
            cwd: encode_os(root.path().as_os_str()),
            args: vec![encode_os(std::ffi::OsStr::new("x.pgn"))],
        };
        assert_eq!(
            send_raw(endpoint.port, serde_json::to_vec(&wrong).unwrap()).unwrap(),
            "err\n"
        );
        assert_eq!(
            send_raw(endpoint.port, b"not json".to_vec()).unwrap(),
            "err\n"
        );
        // An oversized request is rejected; the server may close before the
        // client finishes writing, which is also a rejection.
        if let Ok(reply) = send_raw(endpoint.port, vec![b'x'; MAX_REQUEST_BYTES + 10]) {
            assert_eq!(reply, "err\n");
        }
        let mut bad_cwd = wrong.clone();
        bad_cwd.token = endpoint.token.clone();
        bad_cwd.cwd = encode_os(std::ffi::OsStr::new("relative/path"));
        assert_eq!(
            send_raw(endpoint.port, serde_json::to_vec(&bad_cwd).unwrap()).unwrap(),
            "err\n"
        );
        std::thread::sleep(Duration::from_millis(120));
        assert!(inbox.drain().is_empty());
    }
}

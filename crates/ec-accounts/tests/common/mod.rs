#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ec_accounts::{
    AccountDownloadFilePort, AccountsError, ByteStream, CancelToken, FeedbackMessage, FeedbackSink,
    HttpClient, HttpError, HttpHeaders, HttpRequest, HttpResponse, HttpStream, LichessDownloadPort,
    LichessDownloadRequest, LogSink, ProgressEvent, ProgressSink,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub fn fixture(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[derive(Clone)]
pub struct MockReply {
    pub status: u16,
    pub status_text: String,
    pub url: String,
    pub headers: HttpHeaders,
    pub body: Vec<u8>,
    pub chunks: Option<Vec<Vec<u8>>>,
    pub stream_delay: Option<Duration>,
    pub response_delay: Option<Duration>,
    pub error: Option<HttpError>,
}

impl MockReply {
    pub fn body(status: u16, status_text: &str, url: &str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            status_text: status_text.to_string(),
            url: url.to_string(),
            headers: HttpHeaders::new(),
            body: body.into(),
            chunks: None,
            stream_delay: None,
            response_delay: None,
            error: None,
        }
    }

    pub fn json(status: u16, status_text: &str, url: &str, body: impl Into<Vec<u8>>) -> Self {
        let mut reply = Self::body(status, status_text, url, body);
        reply.headers = HttpHeaders::new().with("Content-Type", "application/json");
        reply
    }

    pub fn ok_json(url: &str, body: impl Into<Vec<u8>>) -> Self {
        Self::json(200, "OK", url, body)
    }

    pub fn status(status: u16, status_text: &str, url: &str) -> Self {
        Self::body(status, status_text, url, Vec::new())
    }

    pub fn error(error: HttpError) -> Self {
        let mut reply = Self::body(0, "", "", Vec::new());
        reply.error = Some(error);
        reply
    }

    pub fn chunks(mut self, chunks: Vec<Vec<u8>>, delay: Option<Duration>) -> Self {
        self.chunks = Some(chunks);
        self.stream_delay = delay;
        self
    }

    pub fn headers(mut self, headers: HttpHeaders) -> Self {
        self.headers = headers;
        self
    }

    pub fn delay(mut self, delay: Duration) -> Self {
        self.response_delay = Some(delay);
        self
    }
}

pub struct MockHttpClient {
    queue: Mutex<VecDeque<MockReply>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl MockHttpClient {
    pub fn new(replies: Vec<MockReply>) -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(replies.into()),
            requests: Mutex::new(Vec::new()),
        })
    }

    pub fn push(&self, reply: MockReply) {
        self.queue.lock().unwrap().push_back(reply);
    }

    pub fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }

    pub fn request_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    pub fn take_requests(&self) -> Vec<HttpRequest> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }

    fn next_reply(&self) -> MockReply {
        self.queue
            .lock()
            .unwrap()
            .pop_front()
            .expect("MockHttpClient has no queued reply")
    }
}

async fn wait_cancellable(delay: Option<Duration>, cancel: &CancelToken) -> Result<(), HttpError> {
    match delay {
        Some(delay) if !delay.is_zero() => {
            tokio::select! {
                _ = tokio::time::sleep(delay) => Ok(()),
                _ = cancel.cancelled() => Err(HttpError::Cancelled),
            }
        }
        _ => Ok(()),
    }
}

#[async_trait]
impl HttpClient for MockHttpClient {
    async fn send(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpResponse, HttpError> {
        if cancel.is_cancelled() {
            return Err(HttpError::Cancelled);
        }
        self.requests.lock().unwrap().push(request);
        let reply = self.next_reply();
        wait_cancellable(reply.response_delay, cancel).await?;
        if let Some(error) = reply.error {
            return Err(error);
        }
        Ok(HttpResponse {
            status: reply.status,
            status_text: reply.status_text,
            url: reply.url,
            headers: reply.headers,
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
        self.requests.lock().unwrap().push(request);
        let reply = self.next_reply();
        wait_cancellable(reply.response_delay, cancel).await?;
        if let Some(error) = reply.error {
            return Err(error);
        }
        let content_length = if let Some(chunks) = reply.chunks.as_ref() {
            Some(chunks.iter().map(|chunk| chunk.len() as u64).sum())
        } else {
            Some(reply.body.len() as u64)
        };
        let body: ByteStream = if let Some(chunks) = reply.chunks {
            let delay = reply.stream_delay.unwrap_or_default();
            Box::pin(futures_util::stream::unfold(
                (chunks.into_iter(), delay, true),
                |(mut iter, delay, first)| async move {
                    let chunk = iter.next()?;
                    if !first && !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    Some((Ok(chunk), (iter, delay, false)))
                },
            ))
        } else {
            Box::pin(futures_util::stream::once(async move { Ok(reply.body) }))
        };
        Ok(HttpStream {
            status: reply.status,
            status_text: reply.status_text,
            url: reply.url,
            headers: reply.headers,
            content_length,
            body,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LogEntry {
    pub level: &'static str,
    pub message: String,
}

#[derive(Default)]
pub struct RecordingLog {
    entries: Mutex<Vec<LogEntry>>,
}

impl RecordingLog {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn entries(&self) -> Vec<LogEntry> {
        self.entries.lock().unwrap().clone()
    }

    pub fn infos(&self) -> Vec<String> {
        self.entries()
            .into_iter()
            .filter(|entry| entry.level == "info")
            .map(|entry| entry.message)
            .collect()
    }

    pub fn errors(&self) -> Vec<String> {
        self.entries()
            .into_iter()
            .filter(|entry| entry.level == "error")
            .map(|entry| entry.message)
            .collect()
    }
}

impl LogSink for RecordingLog {
    fn info(&self, message: &str) {
        self.entries.lock().unwrap().push(LogEntry {
            level: "info",
            message: message.to_string(),
        });
    }

    fn error(&self, message: &str) {
        self.entries.lock().unwrap().push(LogEntry {
            level: "error",
            message: message.to_string(),
        });
    }
}

#[derive(Default)]
pub struct RecordingFeedback {
    failures: Mutex<Vec<(Option<String>, FeedbackMessage)>>,
}

impl RecordingFeedback {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn failures(&self) -> Vec<(Option<String>, FeedbackMessage)> {
        self.failures.lock().unwrap().clone()
    }
}

impl FeedbackSink for RecordingFeedback {
    fn fail(&self, id: Option<&str>, message: FeedbackMessage) {
        self.failures
            .lock()
            .unwrap()
            .push((id.map(str::to_string), message));
    }
}

#[derive(Default)]
pub struct RecordingProgress {
    events: Mutex<Vec<ProgressEvent>>,
}

impl RecordingProgress {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn events(&self) -> Vec<ProgressEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl ProgressSink for RecordingProgress {
    fn emit(&self, event: ProgressEvent) {
        self.events.lock().unwrap().push(event);
    }
}

pub struct MockFiles {
    pub path: String,
    pub cleared: Mutex<Vec<String>>,
    pub appended: Mutex<Vec<(String, String)>>,
    pub clear_error: Mutex<Option<AccountsError>>,
    pub append_error: Mutex<Option<AccountsError>>,
    pub append_gate: Mutex<Option<oneshot::Receiver<()>>>,
}

impl MockFiles {
    pub fn new(path: &str) -> Arc<Self> {
        Arc::new(Self {
            path: path.to_string(),
            cleared: Mutex::new(Vec::new()),
            appended: Mutex::new(Vec::new()),
            clear_error: Mutex::new(None),
            append_error: Mutex::new(None),
            append_gate: Mutex::new(None),
        })
    }

    pub fn appended(&self) -> Vec<(String, String)> {
        self.appended.lock().unwrap().clone()
    }

    pub fn cleared(&self) -> Vec<String> {
        self.cleared.lock().unwrap().clone()
    }
}

#[async_trait]
impl AccountDownloadFilePort for MockFiles {
    async fn path_for(&self, _filename: &str) -> Result<String, AccountsError> {
        Ok(self.path.clone())
    }

    async fn clear(&self, path: &str) -> Result<(), AccountsError> {
        if let Some(error) = self.clear_error.lock().unwrap().take() {
            return Err(error);
        }
        self.cleared.lock().unwrap().push(path.to_string());
        Ok(())
    }

    async fn append(&self, path: &str, text: &str) -> Result<(), AccountsError> {
        let gate = self.append_gate.lock().unwrap().take();
        if let Some(gate) = gate {
            let _ = gate.await;
        }
        if let Some(error) = self.append_error.lock().unwrap().take() {
            return Err(error);
        }
        self.appended
            .lock()
            .unwrap()
            .push((path.to_string(), text.to_string()));
        Ok(())
    }
}

#[derive(Default)]
pub struct RecordingLichessDownload {
    requests: Mutex<Vec<LichessDownloadRequest>>,
}

impl RecordingLichessDownload {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn requests(&self) -> Vec<LichessDownloadRequest> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl LichessDownloadPort for RecordingLichessDownload {
    async fn download(
        &self,
        input: LichessDownloadRequest,
        cancel: &CancelToken,
    ) -> Result<(), AccountsError> {
        cancel.check()?;
        self.requests.lock().unwrap().push(input);
        Ok(())
    }
}

/// Tiny local TCP mock server for reqwest/OAuth integration tests.
pub struct MockHttpServer {
    pub addr: std::net::SocketAddr,
    pub requests: Arc<Mutex<Vec<String>>>,
    handle: Option<JoinHandle<()>>,
}

impl MockHttpServer {
    pub fn start<F>(handler: F) -> Self
    where
        F: Fn(String) -> String + Send + Sync + 'static,
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let handler = Arc::new(handler);
        let handle = tokio::spawn(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let recorded = recorded.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    let request = read_http_message(&mut socket).await;
                    recorded.lock().unwrap().push(request.clone());
                    let response = handler(request);
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self {
            addr,
            requests,
            handle: Some(handle),
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

async fn read_http_message(socket: &mut tokio::net::TcpStream) -> String {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut header_end = None;
    let mut content_length = 0usize;
    while let Ok(read) = socket.read(&mut chunk).await {
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if header_end.is_none() {
            if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let headers = String::from_utf8_lossy(&buffer[..pos]).to_string();
                for line in headers.lines() {
                    if let Some(value) = line
                        .strip_prefix("Content-Length:")
                        .or_else(|| line.strip_prefix("content-length:"))
                    {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if buffer.len() >= end + content_length {
                break;
            }
        }
    }
    String::from_utf8_lossy(&buffer).into_owned()
}

pub fn http_response(status: &str, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

pub fn header_value(request: &HttpRequest, name: &str) -> Option<String> {
    request.headers.get(name).map(str::to_string)
}

pub fn form_param(body: &[u8], name: &str) -> Option<String> {
    url::form_urlencoded::parse(body)
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

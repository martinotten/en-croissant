//! HTTP abstraction, reqwest implementation, retry/backoff and rate limiting.
//!
//! All account and import network traffic goes through [`HttpClient`] so unit
//! tests can use a mock while production shells use [`ReqwestHttpClient`].
//! [`NetworkClient`] wraps any client with retry-with-backoff, per-host rate
//! limiting and cooperative cancellation.

use std::collections::HashMap;
use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{Stream, StreamExt};
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::cancel::CancelToken;
use crate::error::HttpError;
use crate::secret::AccessToken;

/// Ordered HTTP headers with redacted `Debug` output for credential headers.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HttpHeaders {
    entries: Vec<(String, String)>,
}

fn is_sensitive_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
    )
}

impl HttpHeaders {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.insert(name, value);
        self
    }

    /// Inserts or replaces a header (names are compared case-insensitively,
    /// matching HTTP semantics).
    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let value = value.into();
        if let Some((_, existing)) = self
            .entries
            .iter_mut()
            .find(|(key, _)| key.eq_ignore_ascii_case(&name))
        {
            *existing = value;
        } else {
            self.entries.push((name, value));
        }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }

    pub fn extend(&mut self, other: HttpHeaders) {
        for (name, value) in other.entries {
            self.insert(name, value);
        }
    }
}

impl FromIterator<(String, String)> for HttpHeaders {
    fn from_iter<T: IntoIterator<Item = (String, String)>>(iter: T) -> Self {
        let mut headers = Self::new();
        for (name, value) in iter {
            headers.insert(name, value);
        }
        headers
    }
}

impl fmt::Debug for HttpHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (name, value) in &self.entries {
            if is_sensitive_header(name) {
                map.entry(name, &"<redacted>");
            } else {
                map.entry(name, value);
            }
        }
        map.finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

impl HttpMethod {
    fn as_reqwest(self) -> reqwest::Method {
        match self {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Post => reqwest::Method::POST,
        }
    }
}

/// Outgoing request. `Debug` redacts headers and never prints the body (which
/// may contain a PKCE verifier or authorization code).
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: HttpHeaders,
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl HttpRequest {
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            url: url.into(),
            headers: HttpHeaders::new(),
            body: Vec::new(),
        }
    }

    pub fn post(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Post,
            url: url.into(),
            headers: HttpHeaders::new(),
            body: Vec::new(),
        }
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name, value);
        self
    }

    pub fn with_headers(mut self, headers: HttpHeaders) -> Self {
        self.headers.extend(headers);
        self
    }

    /// Adds `Authorization: Bearer <token>` without exposing the token to
    /// `Debug` output.
    pub fn bearer(mut self, token: &AccessToken) -> Self {
        self.headers
            .insert("Authorization", format!("Bearer {}", token.expose_secret()));
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    pub fn json<T: Serialize>(mut self, value: &T) -> Result<Self, serde_json::Error> {
        self.body = serde_json::to_vec(value)?;
        self.headers.insert("Content-Type", "application/json");
        Ok(self)
    }

    pub fn form(mut self, pairs: &[(&str, &str)]) -> Self {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs.iter().copied())
            .finish();
        self.body = body.into_bytes();
        self.headers
            .insert("Content-Type", "application/x-www-form-urlencoded");
        self
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub status_text: String,
    pub url: String,
    pub headers: HttpHeaders,
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("status_text", &self.status_text)
            .field("url", &self.url)
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl HttpResponse {
    /// Mirrors the Fetch API `Response.ok` predicate (2xx).
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.body
    }
}

pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Vec<u8>, HttpError>> + Send>>;

/// Streaming response used by file downloads.
pub struct HttpStream {
    pub status: u16,
    pub status_text: String,
    pub url: String,
    pub headers: HttpHeaders,
    pub content_length: Option<u64>,
    pub body: ByteStream,
}

impl fmt::Debug for HttpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpStream")
            .field("status", &self.status)
            .field("status_text", &self.status_text)
            .field("url", &self.url)
            .field("content_length", &self.content_length)
            .finish_non_exhaustive()
    }
}

/// HTTP client abstraction used by every network feature in this crate.
#[async_trait]
pub trait HttpClient: Send + Sync + 'static {
    async fn send(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpResponse, HttpError>;

    /// Streams a response body. The default implementation delegates to
    /// [`HttpClient::send`] and yields the whole body as one chunk.
    async fn stream(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpStream, HttpError> {
        let response = self.send(request, cancel).await?;
        let len = response.body.len() as u64;
        let body = futures_util::stream::once(async move { Ok(response.body) });
        Ok(HttpStream {
            status: response.status,
            status_text: response.status_text,
            url: response.url,
            headers: response.headers,
            content_length: Some(len),
            body: Box::pin(body),
        })
    }
}

/// Shared fallback runtime for callers that are not inside a tokio runtime
/// (e.g. GPUI's background executor, which is a plain thread pool / GCD
/// queue). reqwest's resolver, hyper connections and tokio timers all require
/// a reactor, so such calls are moved onto this runtime instead of panicking
/// with "there is no reactor running".
fn fallback_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("ec-accounts-http")
            .enable_all()
            .build()
            .expect("failed to start ec-accounts HTTP runtime")
    })
}

/// Runs `future` inside a tokio runtime: directly when the caller already has
/// one, otherwise on the shared fallback runtime (awaiting the join handle works
/// from any executor).
pub async fn run_in_tokio<F>(future: F) -> F::Output
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        return future.await;
    }
    match fallback_runtime().spawn(future).await {
        Ok(output) => output,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(error) => panic!("ec-accounts HTTP task failed: {error}"),
    }
}

fn map_reqwest_error(error: reqwest::Error) -> HttpError {
    if error.is_timeout() {
        HttpError::Timeout
    } else {
        HttpError::Transport(error.to_string())
    }
}

fn collect_headers(headers: &reqwest::header::HeaderMap) -> HttpHeaders {
    let mut out = HttpHeaders::new();
    for (name, value) in headers {
        if let Ok(value) = value.to_str() {
            out.insert(name.as_str(), value.to_string());
        }
    }
    out
}

/// Reqwest-backed HTTP client using the same reqwest version/features as the
/// shipping Tauri crate.
#[derive(Clone, Debug)]
pub struct ReqwestHttpClient {
    client: reqwest::Client,
}

impl Default for ReqwestHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ReqwestHttpClient {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }

    pub fn from_client(client: reqwest::Client) -> Self {
        Self { client }
    }

    /// Client that does not follow redirects (OAuth token exchange).
    pub fn no_redirects() -> Result<Self, reqwest::Error> {
        Ok(Self {
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        })
    }

    fn build_request(&self, request: &HttpRequest) -> Result<reqwest::RequestBuilder, HttpError> {
        let mut builder = self
            .client
            .request(request.method.as_reqwest(), &request.url);
        for (name, value) in request.headers.iter() {
            builder = builder.header(name, value);
        }
        if !request.body.is_empty() {
            builder = builder.body(request.body.clone());
        }
        Ok(builder)
    }
}

#[async_trait]
impl HttpClient for ReqwestHttpClient {
    async fn send(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpResponse, HttpError> {
        let client = self.clone();
        let cancel = cancel.clone();
        run_in_tokio(async move { client.send_in_runtime(request, &cancel).await }).await
    }

    async fn stream(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpStream, HttpError> {
        let client = self.clone();
        let cancel = cancel.clone();
        run_in_tokio(async move { client.stream_in_runtime(request, &cancel).await }).await
    }
}

impl ReqwestHttpClient {
    async fn send_in_runtime(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpResponse, HttpError> {
        if cancel.is_cancelled() {
            return Err(HttpError::Cancelled);
        }
        let builder = self.build_request(&request)?;
        let response = tokio::select! {
            result = builder.send() => result.map_err(map_reqwest_error)?,
            _ = cancel.cancelled() => return Err(HttpError::Cancelled),
        };
        let status = response.status().as_u16();
        let status_text = response
            .status()
            .canonical_reason()
            .unwrap_or("")
            .to_string();
        let url = response.url().to_string();
        let headers = collect_headers(response.headers());
        let body = tokio::select! {
            result = response.bytes() => result.map_err(map_reqwest_error)?.to_vec(),
            _ = cancel.cancelled() => return Err(HttpError::Cancelled),
        };
        Ok(HttpResponse {
            status,
            status_text,
            url,
            headers,
            body,
        })
    }

    async fn stream_in_runtime(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpStream, HttpError> {
        if cancel.is_cancelled() {
            return Err(HttpError::Cancelled);
        }
        let builder = self.build_request(&request)?;
        let response = tokio::select! {
            result = builder.send() => result.map_err(map_reqwest_error)?,
            _ = cancel.cancelled() => return Err(HttpError::Cancelled),
        };
        let status = response.status().as_u16();
        let status_text = response
            .status()
            .canonical_reason()
            .unwrap_or("")
            .to_string();
        let url = response.url().to_string();
        let headers = collect_headers(response.headers());
        let content_length = response.content_length();
        let body = response
            .bytes_stream()
            .map(|item| item.map(|chunk| chunk.to_vec()).map_err(map_reqwest_error));
        Ok(HttpStream {
            status,
            status_text,
            url,
            headers,
            content_length,
            body: Box::pin(body),
        })
    }
}

/// Retry policy with exponential backoff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total number of attempts (1 disables retries).
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(5),
        }
    }
}

impl RetryPolicy {
    pub fn none() -> Self {
        Self {
            max_attempts: 1,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
        }
    }

    /// Delay before the next attempt after `attempt` failed (1-based).
    pub fn delay_for(&self, attempt: u32) -> Duration {
        if attempt <= 1 || self.base_delay.is_zero() {
            return self.base_delay.min(self.max_delay);
        }
        let shift = (attempt - 1).min(31);
        let multiplier = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.base_delay
            .saturating_mul(multiplier)
            .min(self.max_delay)
    }
}

/// Minimum interval between requests to the same host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateLimitPolicy {
    pub min_interval: Duration,
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            min_interval: Duration::from_millis(100),
        }
    }
}

impl RateLimitPolicy {
    pub fn none() -> Self {
        Self {
            min_interval: Duration::ZERO,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkPolicy {
    pub retry: RetryPolicy,
    pub rate_limit: RateLimitPolicy,
}

impl NetworkPolicy {
    /// Disables retry and throttling (useful for deterministic mock tests).
    pub fn none() -> Self {
        Self {
            retry: RetryPolicy::none(),
            rate_limit: RateLimitPolicy::none(),
        }
    }
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 408 | 425 | 429) || (500..600).contains(&status)
}

fn is_retryable_error(error: &HttpError) -> bool {
    matches!(error, HttpError::Transport(_) | HttpError::Timeout)
}

fn retry_after_seconds(headers: &HttpHeaders) -> Option<u64> {
    headers.get("retry-after")?.trim().parse().ok()
}

async fn sleep_cancellable(delay: Duration, cancel: &CancelToken) -> Result<(), HttpError> {
    if cancel.is_cancelled() {
        return Err(HttpError::Cancelled);
    }
    if delay.is_zero() {
        return Ok(());
    }
    tokio::select! {
        _ = tokio::time::sleep(delay) => {
            if cancel.is_cancelled() {
                Err(HttpError::Cancelled)
            } else {
                Ok(())
            }
        }
        _ = cancel.cancelled() => Err(HttpError::Cancelled),
    }
}

/// HTTP client decorator adding cancellation, per-host rate limiting and
/// retry with exponential backoff (honouring `Retry-After`).
#[derive(Clone)]
pub struct NetworkClient {
    inner: Arc<dyn HttpClient>,
    policy: NetworkPolicy,
    next_request: Arc<Mutex<HashMap<String, tokio::time::Instant>>>,
}

impl fmt::Debug for NetworkClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkClient")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl NetworkClient {
    pub fn new(inner: Arc<dyn HttpClient>) -> Self {
        Self::with_policy(inner, NetworkPolicy::default())
    }

    pub fn with_policy(inner: Arc<dyn HttpClient>, policy: NetworkPolicy) -> Self {
        Self {
            inner,
            policy,
            next_request: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn policy(&self) -> &NetworkPolicy {
        &self.policy
    }

    pub fn into_arc(self) -> Arc<dyn HttpClient> {
        Arc::new(self)
    }

    async fn wait_for_rate_limit(&self, url: &str, cancel: &CancelToken) -> Result<(), HttpError> {
        let interval = self.policy.rate_limit.min_interval;
        if interval.is_zero() {
            return Ok(());
        }
        let host = url::Url::parse(url)
            .ok()
            .and_then(|parsed| parsed.host_str().map(str::to_string))
            .unwrap_or_else(|| url.to_string());
        let wait = {
            let mut next = self
                .next_request
                .lock()
                .expect("rate limiter lock poisoned");
            let now = tokio::time::Instant::now();
            let scheduled = next.get(&host).copied().unwrap_or(now).max(now);
            next.insert(host, scheduled + interval);
            scheduled.duration_since(now)
        };
        sleep_cancellable(wait, cancel).await
    }

    fn backoff_delay(&self, attempt: u32, headers: Option<&HttpHeaders>) -> Duration {
        if let Some(seconds) = headers.and_then(retry_after_seconds) {
            Duration::from_secs(seconds).min(self.policy.retry.max_delay)
        } else {
            self.policy.retry.delay_for(attempt)
        }
    }
}

#[async_trait]
impl HttpClient for NetworkClient {
    async fn send(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpResponse, HttpError> {
        let client = self.clone();
        let cancel = cancel.clone();
        run_in_tokio(async move { client.send_in_runtime(request, &cancel).await }).await
    }

    async fn stream(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpStream, HttpError> {
        let client = self.clone();
        let cancel = cancel.clone();
        run_in_tokio(async move { client.stream_in_runtime(request, &cancel).await }).await
    }
}

impl NetworkClient {
    async fn send_in_runtime(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpResponse, HttpError> {
        let attempts = self.policy.retry.max_attempts.max(1);
        let mut attempt = 1;
        loop {
            cancel.check().map_err(|_| HttpError::Cancelled)?;
            self.wait_for_rate_limit(&request.url, cancel).await?;

            match self.inner.send(request.clone(), cancel).await {
                Ok(response) => {
                    if is_retryable_status(response.status) && attempt < attempts {
                        let delay = self.backoff_delay(attempt, Some(&response.headers));
                        sleep_cancellable(delay, cancel).await?;
                        attempt += 1;
                        continue;
                    }
                    return Ok(response);
                }
                Err(error) => {
                    if cancel.is_cancelled() {
                        return Err(HttpError::Cancelled);
                    }
                    if is_retryable_error(&error) && attempt < attempts {
                        let delay = self.backoff_delay(attempt, None);
                        sleep_cancellable(delay, cancel).await?;
                        attempt += 1;
                        continue;
                    }
                    return Err(error);
                }
            }
        }
    }

    async fn stream_in_runtime(
        &self,
        request: HttpRequest,
        cancel: &CancelToken,
    ) -> Result<HttpStream, HttpError> {
        let attempts = self.policy.retry.max_attempts.max(1);
        let mut attempt = 1;
        loop {
            cancel.check().map_err(|_| HttpError::Cancelled)?;
            self.wait_for_rate_limit(&request.url, cancel).await?;

            match self.inner.stream(request.clone(), cancel).await {
                Ok(stream) => {
                    if is_retryable_status(stream.status) && attempt < attempts {
                        let delay = self.backoff_delay(attempt, Some(&stream.headers));
                        drop(stream);
                        sleep_cancellable(delay, cancel).await?;
                        attempt += 1;
                        continue;
                    }
                    return Ok(stream);
                }
                Err(error) => {
                    if cancel.is_cancelled() {
                        return Err(HttpError::Cancelled);
                    }
                    if is_retryable_error(&error) && attempt < attempts {
                        let delay = self.backoff_delay(attempt, None);
                        sleep_cancellable(delay, cancel).await?;
                        attempt += 1;
                        continue;
                    }
                    return Err(error);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_are_case_insensitive_and_redact_authorization() {
        let mut headers = HttpHeaders::new();
        headers.insert("User-Agent", "EnCroissant");
        headers.insert("Authorization", "Bearer secret-token");
        assert_eq!(headers.get("user-agent"), Some("EnCroissant"));
        assert_eq!(headers.get("authorization"), Some("Bearer secret-token"));
        let debug = format!("{headers:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("secret-token"));
    }

    #[test]
    fn request_debug_redacts_body_and_headers() {
        let token = AccessToken::new("secret-token");
        let request = HttpRequest::post("https://lichess.org/api/token")
            .bearer(&token)
            .body("code_verifier=secret-verifier");
        let debug = format!("{request:?}");
        assert!(!debug.contains("secret-token"));
        assert!(!debug.contains("secret-verifier"));
        assert!(debug.contains("body_len",));
    }

    /// Minimal executor with no tokio context, like GPUI's background executor.
    fn block_on_without_tokio<F: std::future::Future>(future: F) -> F::Output {
        use std::task::{Context, Poll, Wake, Waker};
        struct ThreadWaker(std::thread::Thread);
        impl Wake for ThreadWaker {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
        let mut context = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        loop {
            if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
                return output;
            }
            std::thread::park();
        }
    }

    fn serve_once(body: &'static str) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 4096];
            let _ = socket.read(&mut buffer);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).unwrap();
        });
        // `localhost` exercises reqwest's DNS resolver, which panicked outside
        // a tokio runtime ("there is no reactor running").
        format!("http://localhost:{}/", address.port())
    }

    #[test]
    fn reqwest_client_works_outside_a_tokio_runtime() {
        let url = serve_once("ok");
        let client = ReqwestHttpClient::new();
        let response =
            block_on_without_tokio(client.send(HttpRequest::get(url), &CancelToken::new()))
                .expect("request succeeds without an ambient tokio runtime");
        assert_eq!(response.status, 200);
        assert_eq!(response.text(), "ok");
    }

    #[test]
    fn network_client_works_outside_a_tokio_runtime() {
        let url = serve_once("fine");
        let client = NetworkClient::new(Arc::new(ReqwestHttpClient::new()));
        let response =
            block_on_without_tokio(client.send(HttpRequest::get(url), &CancelToken::new()))
                .expect("request succeeds without an ambient tokio runtime");
        assert_eq!(response.text(), "fine");
    }

    #[test]
    fn retry_policy_backoff_is_exponential_and_capped() {
        let policy = RetryPolicy {
            max_attempts: 4,
            base_delay: Duration::from_millis(100),
            max_delay: Duration::from_millis(250),
        };
        assert_eq!(policy.delay_for(1), Duration::from_millis(100));
        assert_eq!(policy.delay_for(2), Duration::from_millis(200));
        assert_eq!(policy.delay_for(3), Duration::from_millis(250));
        assert_eq!(RetryPolicy::none().delay_for(2), Duration::ZERO);
    }

    #[test]
    fn response_ok_matches_fetch_2xx_semantics() {
        let make = |status| HttpResponse {
            status,
            status_text: String::new(),
            url: "https://example.test".into(),
            headers: HttpHeaders::new(),
            body: Vec::new(),
        };
        assert!(make(200).ok());
        assert!(make(299).ok());
        assert!(!make(300).ok());
        assert!(!make(404).ok());
        assert!(!make(500).ok());
    }
}

//! Lichess opening explorer client for the GPUI Database panel.
//!
//! Ports the HTTP/options/caching parts of `src/utils/lichess/api.tsx`
//! (`getLichessGames`, `getMasterGames`) and `src/utils/lichess/explorer.ts`
//! (`getLichessGamesQueryParams`, `getMasterGamesQueryParams`). Network traffic
//! goes through [`HttpClient`] wrapped in [`NetworkClient`] with the supplied
//! [`NetworkPolicy`], so retries, rate limiting and cancellation match the
//! rest of this crate.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::cancel::CancelToken;
use crate::error::HttpError;
use crate::headers::{api_headers, api_user_agent};
use crate::http::{HttpClient, HttpHeaders, HttpRequest, NetworkClient, NetworkPolicy};
use crate::lichess::{
    get_lichess_games_query_params, get_master_games_query_params, LichessGamesOptions,
    MasterGamesOptions, PositionData,
};
use crate::secret::AccessToken;

/// Base URL used by both React explorer functions (`explorerURL`).
pub const EXPLORER_BASE_URL: &str = "https://explorer.lichess.org";

/// React's `LichessGamesOptions` (see [`LichessGamesOptions::react_defaults`]).
pub type LichessExplorerOptions = LichessGamesOptions;
/// React's `MasterGamesOptions` (defaults to `{}`).
pub type MastersExplorerOptions = MasterGamesOptions;
/// Shared response shape returned by `/lichess`, `/player` and `/masters`.
pub type ExplorerResponse = PositionData;
pub type LichessExplorerResponse = PositionData;
pub type MastersExplorerResponse = PositionData;

/// Explorer endpoint selected for a request (also carried by errors).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ExplorerEndpoint {
    Lichess,
    Player,
    Masters,
}

impl ExplorerEndpoint {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lichess => "lichess",
            Self::Player => "player",
            Self::Masters => "masters",
        }
    }

    /// Label used by React's error messages.
    pub fn label(self) -> &'static str {
        match self {
            Self::Lichess | Self::Player => "Lichess games",
            Self::Masters => "master games",
        }
    }
}

impl fmt::Display for ExplorerEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn lichess_endpoint(options: &LichessExplorerOptions) -> ExplorerEndpoint {
    match options.player.as_deref() {
        Some(player) if !player.is_empty() => ExplorerEndpoint::Player,
        _ => ExplorerEndpoint::Lichess,
    }
}

fn status_suffix(status: u16, status_text: &str) -> String {
    if status_text.is_empty() {
        status.to_string()
    } else {
        format!("{status} {status_text}")
    }
}

/// Failure from a Lichess opening explorer request.
#[derive(Clone, Debug, PartialEq)]
pub enum ExplorerError {
    /// HTTP 429. `retry_after` is parsed from the numeric `Retry-After` header
    /// when the server sent one.
    RateLimited {
        endpoint: ExplorerEndpoint,
        status: u16,
        status_text: String,
        retry_after: Option<Duration>,
    },
    /// HTTP 401. The Lichess explorer requires a bearer token (or the token
    /// expired/was revoked).
    Unauthorized {
        endpoint: ExplorerEndpoint,
        status: u16,
        status_text: String,
    },
    /// Any other non-2xx response.
    Http {
        endpoint: ExplorerEndpoint,
        status: u16,
        status_text: String,
    },
    /// Transport/timeout failure from the HTTP client.
    Network {
        endpoint: ExplorerEndpoint,
        message: String,
    },
    /// The client was configured with network access disabled
    /// ([`ExplorerClient::with_network_enabled`]).
    NetworkDisabled {
        endpoint: ExplorerEndpoint,
    },
    Cancelled,
    /// A 2xx response whose body was not a single valid JSON response (for
    /// example a multi-line NDJSON body, matching `Response.json()`).
    InvalidResponse {
        endpoint: ExplorerEndpoint,
        message: String,
    },
}

impl ExplorerError {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::RateLimited { status, .. }
            | Self::Unauthorized { status, .. }
            | Self::Http { status, .. } => Some(*status),
            Self::Network { .. }
            | Self::NetworkDisabled { .. }
            | Self::Cancelled
            | Self::InvalidResponse { .. } => None,
        }
    }

    pub fn is_rate_limited(&self) -> bool {
        matches!(self, Self::RateLimited { .. })
    }

    pub fn is_unauthorized(&self) -> bool {
        matches!(self, Self::Unauthorized { .. })
    }

    pub fn is_network_disabled(&self) -> bool {
        matches!(self, Self::NetworkDisabled { .. })
    }

    /// Server-provided `Retry-After` hint (only for [`ExplorerError::RateLimited`]).
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::RateLimited { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// Short UI hint for retryable rate-limit errors.
    pub fn retry_hint(&self) -> Option<String> {
        match self {
            Self::RateLimited { retry_after, .. } => Some(match retry_after {
                Some(delay) => format!("Retry after {}s", delay.as_secs()),
                None => "Rate limited; retry later".to_string(),
            }),
            _ => None,
        }
    }
}

impl fmt::Display for ExplorerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RateLimited {
                endpoint,
                status,
                status_text,
                retry_after,
            } => {
                write!(
                    f,
                    "Failed to fetch {}: {} (rate limited; {})",
                    endpoint.label(),
                    status_suffix(*status, status_text),
                    retry_after
                        .map(|delay| format!("retry after {}s", delay.as_secs()))
                        .unwrap_or_else(|| "retry later".to_string())
                )
            }
            Self::Unauthorized {
                endpoint,
                status,
                status_text,
            } => write!(
                f,
                "Failed to fetch {}: {} (Lichess authentication required)",
                endpoint.label(),
                status_suffix(*status, status_text)
            ),
            Self::Http {
                endpoint,
                status,
                status_text,
            } => write!(
                f,
                "Failed to fetch {}: {}",
                endpoint.label(),
                status_suffix(*status, status_text)
            ),
            Self::Network { endpoint, message } => {
                write!(f, "Failed to fetch {}: {message}", endpoint.label())
            }
            Self::NetworkDisabled { endpoint } => {
                write!(
                    f,
                    "Failed to fetch {}: network disabled by policy",
                    endpoint.label()
                )
            }
            Self::Cancelled => f.write_str("Operation cancelled"),
            Self::InvalidResponse { endpoint, message } => {
                write!(f, "Invalid response from {endpoint}: {message}")
            }
        }
    }
}

impl std::error::Error for ExplorerError {}

impl Serialize for ExplorerError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::ser::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

/// URL for `getLichessGames`: `/lichess` unless a non-empty player is set,
/// then `/player` (same `options.player` truthiness check as React).
pub fn lichess_explorer_url(fen: &str, options: &LichessExplorerOptions) -> String {
    let endpoint = lichess_endpoint(options);
    let query = get_lichess_games_query_params(fen, Some(options));
    format!("{EXPLORER_BASE_URL}/{}?{query}", endpoint.as_str())
}

/// URL for `getMasterGames`.
pub fn masters_explorer_url(fen: &str, options: &MastersExplorerOptions) -> String {
    let query = get_master_games_query_params(fen, Some(options));
    format!("{EXPLORER_BASE_URL}/masters?{query}")
}

/// Parses an explorer response body exactly like React's `await res.json()`:
/// the whole body must be one JSON document. A single JSON object followed by
/// a newline is fine; multi-line NDJSON is not split (React never iterates
/// lines on `/player`).
pub fn parse_explorer_response(
    endpoint: ExplorerEndpoint,
    body: &[u8],
) -> Result<ExplorerResponse, ExplorerError> {
    serde_json::from_slice(body).map_err(|error| ExplorerError::InvalidResponse {
        endpoint,
        message: error.to_string(),
    })
}

/// In-memory response-cache configuration.
///
/// SWR's immutable cache keeps results per request key for the lifetime of
/// the app; this client mirrors that with a small LRU + TTL cache keyed by the
/// full request URL. The default 3 h TTL matches the explorer's observed
/// `Cache-Control: public, max-age=10800`. Set `ttl` to zero or `capacity` to
/// zero to disable caching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExplorerCachePolicy {
    pub ttl: Duration,
    pub capacity: usize,
}

impl Default for ExplorerCachePolicy {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(3 * 60 * 60),
            capacity: 128,
        }
    }
}

impl ExplorerCachePolicy {
    pub fn disabled() -> Self {
        Self {
            ttl: Duration::ZERO,
            capacity: 0,
        }
    }

    pub fn new(ttl: Duration, capacity: usize) -> Self {
        Self { ttl, capacity }
    }

    fn enabled(&self) -> bool {
        !self.ttl.is_zero() && self.capacity > 0
    }
}

#[derive(Clone)]
struct CacheEntry {
    response: PositionData,
    expires_at: Instant,
    last_used: u64,
}

struct ResponseCache {
    entries: HashMap<String, CacheEntry>,
    tick: u64,
}

impl ResponseCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            tick: 0,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn get(&mut self, url: &str, now: Instant) -> Option<PositionData> {
        if self
            .entries
            .get(url)
            .is_some_and(|entry| now >= entry.expires_at)
        {
            self.entries.remove(url);
            return None;
        }
        let tick = self.next_tick();
        let entry = self.entries.get_mut(url)?;
        entry.last_used = tick;
        Some(entry.response.clone())
    }

    fn insert(
        &mut self,
        url: String,
        response: PositionData,
        policy: ExplorerCachePolicy,
        now: Instant,
    ) {
        if !policy.enabled() {
            return;
        }
        let tick = self.next_tick();
        self.entries.insert(
            url,
            CacheEntry {
                response,
                expires_at: now + policy.ttl,
                last_used: tick,
            },
        );
        while self.entries.len() > policy.capacity {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(url, _)| url.clone())
            else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.tick = 0;
    }

    fn len(&mut self, now: Instant) -> usize {
        self.entries.retain(|_, entry| now < entry.expires_at);
        self.entries.len()
    }
}

fn retry_after_from_headers(headers: &HttpHeaders) -> Option<Duration> {
    headers
        .get("retry-after")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
}

fn status_error(
    endpoint: ExplorerEndpoint,
    status: u16,
    status_text: String,
    retry_after: Option<Duration>,
) -> ExplorerError {
    match status {
        429 => ExplorerError::RateLimited {
            endpoint,
            status,
            status_text,
            retry_after,
        },
        401 => ExplorerError::Unauthorized {
            endpoint,
            status,
            status_text,
        },
        _ => ExplorerError::Http {
            endpoint,
            status,
            status_text,
        },
    }
}

/// Opening-explorer client with `NetworkClient` retry/rate limiting, optional
/// bearer token, and an in-memory TTL/LRU response cache keyed by URL.
///
/// Cheap to clone; clones share the response cache and HTTP client.
#[derive(Clone)]
pub struct ExplorerClient {
    http: Arc<dyn HttpClient>,
    user_agent: String,
    cache: Arc<Mutex<ResponseCache>>,
    cache_policy: ExplorerCachePolicy,
    network_enabled: bool,
}

impl fmt::Debug for ExplorerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExplorerClient")
            .field("user_agent", &self.user_agent)
            .field("cache_policy", &self.cache_policy)
            .field("network_enabled", &self.network_enabled)
            .finish_non_exhaustive()
    }
}

impl ExplorerClient {
    /// Wraps `http` in [`NetworkClient`] with `policy` (retry/rate limiting).
    pub fn new(http: Arc<dyn HttpClient>, policy: NetworkPolicy) -> Self {
        let http: Arc<dyn HttpClient> = Arc::new(NetworkClient::with_policy(http, policy));
        Self::from_http(http)
    }

    /// Uses an HTTP client as-is (already wrapped, or a test mock).
    pub fn from_http(http: Arc<dyn HttpClient>) -> Self {
        Self {
            http,
            user_agent: api_user_agent(None),
            cache: Arc::new(Mutex::new(ResponseCache::new())),
            cache_policy: ExplorerCachePolicy::default(),
            network_enabled: true,
        }
    }

    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = user_agent.into();
        self
    }

    pub fn with_user_agent_version(self, version: Option<&str>) -> Self {
        self.with_user_agent(api_user_agent(version))
    }

    pub fn with_cache_policy(mut self, policy: ExplorerCachePolicy) -> Self {
        self.cache_policy = policy;
        if let Ok(mut cache) = self.cache.lock() {
            cache.clear();
        }
        self
    }

    pub fn with_cache_ttl(self, ttl: Duration) -> Self {
        let policy = ExplorerCachePolicy {
            ttl,
            ..self.cache_policy
        };
        self.with_cache_policy(policy)
    }

    pub fn with_cache_capacity(self, capacity: usize) -> Self {
        let policy = ExplorerCachePolicy {
            capacity,
            ..self.cache_policy
        };
        self.with_cache_policy(policy)
    }

    pub fn without_cache(self) -> Self {
        self.with_cache_policy(ExplorerCachePolicy::disabled())
    }

    /// Enables/disables network access (default enabled). When disabled,
    /// cache hits are still served and misses return
    /// [`ExplorerError::NetworkDisabled`] without touching the HTTP client.
    pub fn with_network_enabled(mut self, enabled: bool) -> Self {
        self.network_enabled = enabled;
        self
    }

    pub fn cache_policy(&self) -> ExplorerCachePolicy {
        self.cache_policy
    }

    pub fn network_enabled(&self) -> bool {
        self.network_enabled
    }

    pub fn clear_cache(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.clear();
        }
    }

    pub fn cached_urls(&self) -> Vec<String> {
        let mut cache = self.cache.lock().expect("explorer cache lock poisoned");
        let now = Instant::now();
        cache.entries.retain(|_, entry| now < entry.expires_at);
        let mut urls: Vec<String> = cache.entries.keys().cloned().collect();
        urls.sort();
        urls
    }

    pub fn cache_len(&self) -> usize {
        let mut cache = self.cache.lock().expect("explorer cache lock poisoned");
        cache.len(Instant::now())
    }

    pub fn lichess_url(&self, fen: &str, options: &LichessExplorerOptions) -> String {
        lichess_explorer_url(fen, options)
    }

    pub fn masters_url(&self, fen: &str, options: &MastersExplorerOptions) -> String {
        masters_explorer_url(fen, options)
    }

    /// Equivalent to React `getLichessGames(fen, options, token)`.
    pub async fn get_lichess_games(
        &self,
        fen: &str,
        options: &LichessExplorerOptions,
        token: Option<&AccessToken>,
        cancel: &CancelToken,
    ) -> Result<LichessExplorerResponse, ExplorerError> {
        let endpoint = lichess_endpoint(options);
        let url = lichess_explorer_url(fen, options);
        self.fetch(endpoint, url, token, cancel).await
    }

    /// Equivalent to React `getMasterGames(fen, options, token)`.
    pub async fn get_master_games(
        &self,
        fen: &str,
        options: &MastersExplorerOptions,
        token: Option<&AccessToken>,
        cancel: &CancelToken,
    ) -> Result<MastersExplorerResponse, ExplorerError> {
        let url = masters_explorer_url(fen, options);
        self.fetch(ExplorerEndpoint::Masters, url, token, cancel)
            .await
    }

    async fn fetch(
        &self,
        endpoint: ExplorerEndpoint,
        url: String,
        token: Option<&AccessToken>,
        cancel: &CancelToken,
    ) -> Result<PositionData, ExplorerError> {
        cancel.check().map_err(|_| ExplorerError::Cancelled)?;

        if let Ok(mut cache) = self.cache.lock() {
            let now = Instant::now();
            if let Some(response) = cache.get(&url, now) {
                return Ok(response);
            }
        }

        if !self.network_enabled {
            return Err(ExplorerError::NetworkDisabled { endpoint });
        }

        let extra = match token.filter(|token| !token.is_empty()) {
            Some(token) => HttpHeaders::new()
                .with("Authorization", format!("Bearer {}", token.expose_secret())),
            None => HttpHeaders::new(),
        };
        let request =
            HttpRequest::get(url.clone()).with_headers(api_headers(&self.user_agent, extra));

        let response = match self.http.send(request, cancel).await {
            Ok(response) => response,
            Err(HttpError::Cancelled) => return Err(ExplorerError::Cancelled),
            Err(HttpError::Transport(message)) => {
                return Err(ExplorerError::Network { endpoint, message })
            }
            Err(HttpError::Timeout) => {
                return Err(ExplorerError::Network {
                    endpoint,
                    message: "HTTP request timed out".to_string(),
                })
            }
            Err(HttpError::Status { status, .. }) => {
                return Err(status_error(endpoint, status, String::new(), None))
            }
        };

        if !response.ok() {
            let retry_after = if response.status == 429 {
                retry_after_from_headers(&response.headers)
            } else {
                None
            };
            return Err(status_error(
                endpoint,
                response.status,
                response.status_text.clone(),
                retry_after,
            ));
        }

        let data = parse_explorer_response(endpoint, response.bytes())?;
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(url, data.clone(), self.cache_policy, Instant::now());
        }
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lichess::{LichessGameSpeed, LichessRating, PlayerColor};

    #[test]
    fn react_defaults_match_database_panel_atoms() {
        let lichess = LichessExplorerOptions::react_defaults();
        assert_eq!(
            lichess.speeds,
            Some(vec![
                LichessGameSpeed::Bullet,
                LichessGameSpeed::Blitz,
                LichessGameSpeed::Rapid,
                LichessGameSpeed::Classical,
                LichessGameSpeed::Correspondence,
            ])
        );
        assert_eq!(
            lichess.ratings,
            Some(vec![
                LichessRating::R1000,
                LichessRating::R1200,
                LichessRating::R1400,
                LichessRating::R1600,
                LichessRating::R1800,
                LichessRating::R2000,
                LichessRating::R2200,
                LichessRating::R2500,
            ])
        );
        assert_eq!(lichess.color, Some(PlayerColor::White));
        assert!(lichess.validate().is_ok());

        let masters = MastersExplorerOptions::react_defaults();
        assert_eq!(masters, MastersExplorerOptions::default());
        assert!(masters.validate().is_ok());
    }

    #[test]
    fn endpoint_selection_uses_non_empty_player() {
        let mut options = LichessExplorerOptions::react_defaults();
        assert_eq!(lichess_endpoint(&options), ExplorerEndpoint::Lichess);
        options.player = Some(String::new());
        assert_eq!(lichess_endpoint(&options), ExplorerEndpoint::Lichess);
        options.player = Some("alice".into());
        assert_eq!(lichess_endpoint(&options), ExplorerEndpoint::Player);
    }

    #[test]
    fn cache_evicts_least_recently_used_and_expires() {
        let mut cache = ResponseCache::new();
        let policy = ExplorerCachePolicy::new(Duration::from_secs(60), 2);
        let now = Instant::now();
        let response = PositionData::default();
        cache.insert("a".into(), response.clone(), policy, now);
        cache.insert("b".into(), response.clone(), policy, now);
        assert!(cache.get("a", now).is_some());
        cache.insert("c".into(), response.clone(), policy, now);
        assert_eq!(cache.len(now), 2);
        assert!(cache.get("a", now).is_some());
        assert!(cache.get("b", now).is_none());
        assert!(cache.get("c", now).is_some());
        assert!(cache.get("a", now + Duration::from_secs(61)).is_none());
        assert_eq!(cache.len(now + Duration::from_secs(61)), 0);
    }
}

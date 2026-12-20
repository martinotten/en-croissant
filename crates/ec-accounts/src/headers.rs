//! API header helpers ported from `src/utils/http.ts`.

use std::sync::Arc;

use crate::http::HttpHeaders;

pub const APP_NAME: &str = "EnCroissant";
pub const APP_REPO: &str = "https://github.com/franciscoBSalgueiro/en-croissant";

/// Builds the `User-Agent` value: `EnCroissant/<version> (repo)` when a
/// version is available, otherwise `EnCroissant (repo)`.
pub fn api_user_agent(version: Option<&str>) -> String {
    match version {
        Some(version) => format!("{APP_NAME}/{version} ({APP_REPO})"),
        None => format!("{APP_NAME} ({APP_REPO})"),
    }
}

/// Adds `User-Agent` first, then the extra headers (matching `apiHeaders`).
pub fn api_headers(user_agent: &str, extra: HttpHeaders) -> HttpHeaders {
    let mut headers = HttpHeaders::new().with("User-Agent", user_agent);
    headers.extend(extra);
    headers
}

/// Header provider closure used by the network adapters. It receives the
/// extra headers to spread after `User-Agent` (for example `Authorization`).
pub type HeadersFn = Arc<dyn Fn(HttpHeaders) -> HttpHeaders + Send + Sync>;

pub fn header_provider(user_agent: impl Into<String>) -> HeadersFn {
    let user_agent = user_agent.into();
    Arc::new(move |extra| api_headers(&user_agent, extra))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agent_formats_version_and_repo() {
        assert_eq!(
            api_user_agent(Some("0.16.1")),
            "EnCroissant/0.16.1 (https://github.com/franciscoBSalgueiro/en-croissant)"
        );
        assert_eq!(
            api_user_agent(None),
            "EnCroissant (https://github.com/franciscoBSalgueiro/en-croissant)"
        );
    }

    #[test]
    fn api_headers_keeps_user_agent_and_extra_headers() {
        let headers = api_headers(
            "EnCroissant",
            HttpHeaders::new().with("Authorization", "Bearer secret"),
        );
        assert_eq!(headers.get("User-Agent"), Some("EnCroissant"));
        assert_eq!(headers.get("Authorization"), Some("Bearer secret"));
        assert!(!format!("{headers:?}").contains("secret"));
    }
}

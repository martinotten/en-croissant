//! Shared product identity used by the UI-free account and network crates.
//!
//! The GPUI app re-exports these values from `apps/ec-gpui/src/brand.rs` so a
//! rebrand updates one Rust inventory while `ec-accounts` remains UI-free.
//! Keep the values byte-identical when moving to a new brand; see
//! `docs/gpui/packaging.md` ("Rebrand") for the persistence migration rules.
//! The stable Kingfisher identity (2026-12-22) sets the User-Agent token/repo,
//! Lichess OAuth client id and keyring service below; the upstream-hosted
//! catalog hosts/endpoints intentionally stay unchanged. See
//! `docs/gpui/packaging.md#when-the-final-stable-name-is-chosen`.

/// Product token used in `User-Agent` headers sent by network services.
pub const HTTP_USER_AGENT_TOKEN: &str = "Kingfisher";
/// Repository URL included in `User-Agent` headers.
pub const HTTP_REPO_URL: &str = "https://github.com/martinotten/kingfisher-chess";
/// OAuth client id registered for the shipping desktop application.
pub const LICHESS_OAUTH_CLIENT_ID: &str = "io.github.martinotten.kingfisher-chess";
/// OS credential-store service name used for OAuth tokens. Users see it in the
/// keychain prompt. Tokens saved under the former name are not read.
pub const KEYRING_SERVICE_NAME: &str = "io.github.martinotten.kingfisher-chess.accounts";
/// Primary catalog host name.
pub const CATALOG_HOST: &str = "www.encroissant.org";
/// Download host used by catalog entries.
pub const CATALOG_DB_HOST: &str = "db.encroissant.org";
/// Base URL of the web catalog.
pub const CATALOG_BASE_URL: &str = "https://www.encroissant.org";
/// Puzzle catalog endpoint.
pub const PUZZLE_CATALOG_URL: &str = "https://www.encroissant.org/puzzle_databases";
/// Database catalog endpoint.
pub const DATABASE_CATALOG_URL: &str = "https://www.encroissant.org/databases";
/// Engine catalog endpoint base.
pub const ENGINE_CATALOG_BASE_URL: &str = "https://www.encroissant.org/engines";

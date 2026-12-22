# ec-accounts

UI-framework-free accounts, OAuth, credential-store and network-import service
for En Croissant. This is the Phase 3 **Accounts and imports** port of:

- Rust: `src-tauri/src/oauth.rs` (Lichess OAuth, PKCE, loopback callback) and
  `download_file` in `src-tauri/src/fs.rs`.
- TypeScript: `src/application/accounts/*`,
  `src/application/network-imports/*` (including `getGameFromUrl`),
  `src/adapters/network-accounts/*`, `src/adapters/network-imports/*`
  (Lichess/Chess.com game transports and TCN decoding),
  `src/adapters/tauri/{accountDownloads,networkHttp,openingLookup}.ts`,
  `src/utils/session.ts`, and the network helpers in
  `src/utils/{lichess,chess.com}/api.*` and `src/utils/lichess/explorer.ts`.

It has no dependency on `tauri`, `specta`, `gpui` or `ec-db`. Network traffic
goes through the `HttpClient` trait; tokens go through the `CredentialStore`
trait. It keeps its own `Cargo.lock`, started from `src-tauri/Cargo.lock` so
`reqwest` 0.13.5, `oauth2` 5.0.0, `tokio` 1.54.1, `shakmaty` 0.30.0, `zip`
9.5.0, `tar` 0.4.46 and `flate2` match the shipping app (unused Tauri/DuckDB
entries were pruned by Cargo).

## API

`AccountsService` is the main facade; it is cheap to clone and wires together
an `HttpClient`, a `CredentialStore`, a databases directory/file port,
progress/log/feedback sinks and the OAuth state.

```rust
use std::sync::Arc;
use ec_accounts::{
    AccountsService, CancelToken, InMemoryCredentialStore, KeyringCredentialStore,
    LichessAccountInput, NetworkPolicy, ReqwestHttpClient,
};

// Production: OS credential store + reqwest client + databases directory.
let service = AccountsService::new(
    Arc::new(ReqwestHttpClient::new()),
    Arc::new(KeyringCredentialStore::new()),
    databases_dir,
)
.with_user_agent_version(Some(env!("CARGO_PKG_VERSION")))
.with_network_policy(NetworkPolicy::default());

// Tests / headless embedding: in-memory store, mock HttpClient, no throttling.
let service = AccountsService::new(
    Arc::new(mock_http),
    Arc::new(InMemoryCredentialStore::new()),
    temp_dir,
)
.with_network_policy(NetworkPolicy::none());
```

| Tauri/TS source                                                | Rust API                                                                                                                                                                                                                                                                                                                                                                                                                         |
| -------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `execute_command("authenticate")`, `src-tauri/src/oauth.rs`    | `AccountsService::start_lichess_auth(username, cancel)` → `PendingLichessAuth { auth_url(), wait() }`, `complete_lichess_auth(pending, cancel)`, `AuthState::authorize_url`, `AuthState::with_config`                                                                                                                                                                                                                            |
| `getChessComAccount` / `getLichessAccount`                     | `AccountsService::lookup_chess_com_account`, `lookup_lichess_account` (adapters: `ChessComAccountAdapter`, `LichessAccountAdapter`; use cases: `lookup_chess_com_account`, `lookup_lichess_account`)                                                                                                                                                                                                                             |
| `getStats`                                                     | `ec_accounts::get_stats(&ChessComStats)` (`ChessComStatEntry`, Bullet/Blitz/Rapid/Daily order)                                                                                                                                                                                                                                                                                                                                   |
| `downloadChessCom`                                             | `AccountsService::download_chess_com_games(username, timestamp_ms, cancel)` → `ChessComDownloadReport` (`pgn`, `path`, `filtered_archives`, `fetched_archives`, `games_count`, `failed_archive`)                                                                                                                                                                                                                                 |
| `downloadLichess` + `tauriLichessDownload`                     | `AccountsService::download_lichess_games(username, timestamp_ms, games, token, cancel)` → `LichessDownloadReport` (`url`, `total_size`, `path`, `pgn`); `build_lichess_games_url`, `download_lichess_games` + `LichessDownloadPort`, `FileLichessDownloadPort`                                                                                                                                                                   |
| `execute_command("download_file")`                             | `AccountsService::download_file`, free `ec_accounts::download_file(http, id, url, path, token, finalize, total_size, progress, log, cancel)`; `ArchiveKind` detection and `.zip`/`.tar`/`.tar.gz` extraction                                                                                                                                                                                                                     |
| `getGameFromUrl`, `getChessComGameFromUrl`, `getLichessGame`   | `AccountsService::{get_game_from_url, get_chess_com_game_from_url, get_lichess_game}`, `get_game_from_url`, `get_chess_com_game_from_url`, `ChessComGameAdapter`, `LichessGameAdapter`, `decode_tcn`                                                                                                                                                                                                                             |
| `src/utils/lichess/api.tsx` / `explorer.ts`                    | `get_lichess_games`, `get_master_games`, `get_lichess_games_query_params`, `get_master_games_query_params`, `LichessGamesOptions` (`LichessExplorerOptions`), `MasterGamesOptions` (`MastersExplorerOptions`), `LichessVariant`, `LichessGameSpeed`, `LichessRating`, `PlayerColor`, `PositionData` / `ExplorerResponse`; new `ExplorerClient` (see below); also `get_tablebase_info`, `get_fide_player`, `get_cloud_evaluation` |
| `src/adapters/tauri/openingLookup.ts`                          | `get_opening(root, position, lookup)` + `OpeningTreeNode`/`OpeningLookupPort` traits (shell implements lookup using `ec_db::opening::get_opening_from_fens`)                                                                                                                                                                                                                                                                     |
| `tauriAccountFiles`, `tauriAccountProgress`, `tauriAccountLog` | `AccountDownloadFilePort` / `LocalAccountFiles`, `ProgressSink` / `ProgressEvent` / `channel_sink`, `LogSink`                                                                                                                                                                                                                                                                                                                    |
| `FeedbackPort` messages                                        | `FeedbackSink`, `FeedbackMessage`, `FeedbackText`, `FeedbackTone`, `FeedbackIcon` and constructors (`chess_com_account_not_found`, `chess_com_games_not_found`, …) with the same `Feedback.*` keys/params wire shape                                                                                                                                                                                                             |
| `auth.session` / `src/utils/session.ts`                        | `LichessSession`, `ChessComSession`, `Session` (`camelCase` serde; `accessToken` is `#[serde(skip)]`)                                                                                                                                                                                                                                                                                                                            |

Errors are plain enums: `AccountsError` (serializes as its display string like
`ec_db::DbError`), `HttpError` (`Transport`, `Timeout`, `Cancelled`,
`Status`). Cancellation uses `CancelToken` (`Arc<AtomicBool>` + watch channel):
checked before requests, between retries/archives, while waiting on backoff
and while streaming chunks. A cancelled operation returns
`AccountsError::Cancelled`.

### Downloads and database import

The download use cases perform the same file side effects as the TS code:
Chess.com clears `${username}_chesscom.pgn` in the databases directory, filters
archives by the approximate local month of `timestamp_ms` (or epoch when
`None`), fetches each archive sequentially, joins non-null PGNs with `\n`,
appends each archive's text while awaiting the write before the next fetch,
and reports `chesscom_{username}` progress (0, … 100). Lichess builds the
export URL with `since={timestamp_ms}` when truthy and calls the download port
with `total_size = games > 0 ? games * 900 : null`, writing
`${username}_lichess.pgn` through `download_file` with progress id
`lichess_{username}` (including a final `finished: true, progress: 100` event).

DuckDB import is **not** done in this crate. `ChessComDownloadReport::pgn` and
`LichessDownloadReport::pgn`/`path` give callers the PGN and file path; the
shell passes the path to `ec_db::DbService::convert_pgn` (and
`delete_empty_games`/progress events as in `AccountCard.tsx`).

### Opening explorer for the GPUI Database panel

`ec_accounts::explorer` is the typed client for React's
`getLichessGames` / `getMasterGames` (`src/utils/lichess/api.tsx`) and the
`src/utils/lichess/explorer.ts` query builders. It wraps an `HttpClient` in
`NetworkClient` (same retry/rate-limit policy and cancellation as the rest of
the crate), sends the caller's optional Lichess token as
`Authorization: Bearer …`, and caches successful responses in memory.

```rust
use std::sync::Arc;
use ec_accounts::{
    CancelToken, ExplorerClient, LichessExplorerOptions, MastersExplorerOptions,
    NetworkPolicy, ReqwestHttpClient,
};

let explorer = ExplorerClient::new(
    Arc::new(ReqwestHttpClient::new()),
    NetworkPolicy::default(),
)
.with_user_agent_version(Some(env!("CARGO_PKG_VERSION")));

let token = service.lichess_token(username)?; // from the credential store
let cancel = CancelToken::new();

let lichess = explorer
    .get_lichess_games(
        &fen,
        &LichessExplorerOptions::react_defaults(),
        token.as_ref(),
        &cancel,
    )
    .await?;
let masters = explorer
    .get_master_games(&fen, &MastersExplorerOptions::react_defaults(), token.as_ref(), &cancel)
    .await?;
```

API:

- `ExplorerClient::new(Arc<dyn HttpClient>, NetworkPolicy)` (or
  `from_http`), builders `with_user_agent`, `with_user_agent_version`,
  `with_network_enabled(bool)`, `with_cache_policy(ExplorerCachePolicy)`,
  `with_cache_ttl(Duration)`, `with_cache_capacity(usize)`, `without_cache`.
  The client is cheap to clone; clones share the cache and HTTP client.
  `clear_cache()`, `cache_len()`, `cached_urls()`, `lichess_url()`, and
  `masters_url()` are available for panels/tests.
- `get_lichess_games(&self, fen, options: &LichessExplorerOptions, token:
  Option<&AccessToken>, cancel: &CancelToken) -> Result<PositionData,
  ExplorerError>` and `get_master_games(... &MastersExplorerOptions ...)`.
- Options are the existing `LichessGamesOptions` / `MasterGamesOptions`
  (aliased as `LichessExplorerOptions` / `MastersExplorerOptions`).
  `LichessExplorerOptions::react_defaults()` matches `lichessOptionsAtom`:
  ratings `1000,1200,1400,1600,1800,2000,2200,2500`, speeds
  `bullet,blitz,rapid,classical,correspondence`, `color: white`;
  `MastersExplorerOptions::react_defaults()` is `{}`. `validate()` mirrors the
  zod schemas (color required, non-negative counts).
- URL parity: `/player` is chosen when `options.player` is non-empty,
  otherwise `/lichess` (`/masters` for masters). `player` **and** `color` are
  emitted only when both are present (so `player: Some("alice")` with no
  color still hits `/player?fen=...` with neither param, exactly as React).
  Speeds/ratings are comma-joined and `%2C`-escaped; Lichess `since`/`until`
  format as `YYYY-MM`; master dates as `YYYY`; `moves` is capped at
  `MAX_SAFE_INTEGER`, Lichess `topGames`/`recentGames` at 4, master `topGames`
  at 15; out-of-range/negative counts are omitted; `fen` uses
  `application/x-www-form-urlencoded` encoding (`+` for spaces, `%2F`, …).
  The free functions `get_lichess_games_query_params`,
  `get_master_games_query_params`, `lichess_explorer_url`,
  `masters_explorer_url` expose the same builders.
- Responses are `PositionData` (`ExplorerResponse`): `white`, `draws`,
  `black`, `moves` (`PositionMove` with `uci`, `san`, `averageRating`,
  `white`, `draws`, `black`, optional `opening { eco, name }`), optional
  `topGames` / `recentGames` (`PositionGame` with `uci`, `id`, `winner`,
  `speed`, `mode`, `black`/`white` `{ name, rating }`, `year`, `month`), and
  optional top-level `opening { eco, name }`. `ExplorerOpening` is the
  reusable type. Numbers are `f64` (JS `number`).
- `ExplorerError` (serializes as its display string) has distinct variants:
  `RateLimited { endpoint, status, status_text, retry_after }` for 429 with
  `retry_after()` / `retry_hint()` (numeric `Retry-After` parsed);
  `Unauthorized { … }` for 401; `Http { … }` for other non-2xx;
  `Network { endpoint, message }` for transport/timeout; `NetworkDisabled {
  endpoint }` when `with_network_enabled(false)` blocks a cache miss;
  `Cancelled`; and `InvalidResponse { endpoint, message }` for bad JSON.
  `is_rate_limited()`, `is_unauthorized()`, `is_network_disabled()`,
  `status()` helpers are provided. Tokens never appear in errors or `Debug`.
- `/player` body parsing: React awaits `res.json()` on the whole response; it
  does **not** iterate NDJSON lines or keep the last line. `parse_explorer_response`
  mirrors that exactly (one JSON document, trailing whitespace/newline allowed;
  multi-line NDJSON is `InvalidResponse`).
- Cache: `ExplorerCachePolicy { ttl, capacity }`, default 3 h (matching the
  explorer's observed `max-age=10800`) and 128 entries, LRU eviction, keyed by
  full request URL. Only successful parsed responses are cached; errors and
  cancellations are never cached. A cache hit can be served while network is
  disabled. The 50 ms FEN debounce in `DatabasePanel.tsx` and the missing-token
  warning remain shell/UI responsibilities.
- Existing free functions `get_lichess_games` / `get_master_games` in
  `lichess.rs` remain for `AccountsService`/back-compat and still return
  `AccountsError::LichessExplorer` / `MasterExplorer`; new panels should use
  `ExplorerClient`.

## Credentials

`CredentialStore` has three methods keyed by `(AccountProvider, username)`:

```rust
pub trait CredentialStore: Send + Sync {
    fn set_token(&self, provider: AccountProvider, username: &str, token: &AccessToken) -> Result<(), AccountsError>;
    fn get_token(&self, provider: AccountProvider, username: &str) -> Result<Option<AccessToken>, AccountsError>;
    fn delete_token(&self, provider: AccountProvider, username: &str) -> Result<(), AccountsError>;
}
```

- `KeyringCredentialStore::new()` stores entries in the OS credential store
  under service `io.github.martinotten.kingfisher-chess.accounts` and user key
  `lichess:<username>` / `chesscom:<username>`. It uses `keyring = { version = "4.2", default-features
  = false, features = ["v1"] }`: macOS Keychain Services, Windows Credential
  Manager, and the pure-Rust `zbus-secret-service` store on Linux/BSD. No
  libdbus or OpenSSL development libraries are needed; at runtime Linux needs
  an unlocked Secret Service provider (gnome-keyring/KWallet). Headless tests
  use `InMemoryCredentialStore`; the OS-store test is `#[ignore]` with reason
  `requires an unlocked OS credential store (Keychain/Credential Manager/Secret Service)`.
- `InMemoryCredentialStore` is for tests/ephemeral sessions.
- `AccountsService::sign_in_with_lichess_token` validates the token by loading
  `/api/account`, stores it in the credential store and returns a
  `LichessSession`; `complete_lichess_auth` awaits the OAuth callback and then
  does the same; `load_lichess_session` refreshes from the stored token;
  `sign_out_lichess`/`sign_out` delete the credential. Errors are plain
  `AccountsError::Credential(String)`.

### Secret redaction

- `AccessToken`'s `Debug`/`Display` print `<redacted>`; only
  `expose_secret()` reveals it at the Authorization-header/credential-store
  boundary.
- `HttpHeaders` redacts `Authorization`, `Proxy-Authorization`, `Cookie` and
  `Set-Cookie` in `Debug`; `HttpRequest` prints only `body_len` (never a PKCE
  verifier/code/form body); `HttpResponse` prints only `body_len` (never a
  token response body).
- `AuthState`, `PendingLichessAuth`, `InMemoryCredentialStore`,
  `KeyringCredentialStore`, `AccountsService`, `LichessAccountInput`,
  `LichessDownloadRequest` and `Session` all redact tokens in `Debug`.
- `LichessSession::access_token` is `#[serde(skip)]`, so serializing a session
  or a migration snapshot never exports a token. Logs/feedback/errors contain
  only status/URL/username and never a token (ported TS tests assert this).

## Privacy and telemetry

In the shipping TypeScript app the `telemetry-enabled` preference
(`src/state/atoms/preferences/app.ts`) is consulted **only** in `App.tsx` to
decide whether to call `posthog.capture("app_started", …)`. It does not gate
Lichess/Chess.com account, download, explorer or game-import requests. This
crate therefore deliberately does not add a telemetry gate in front of account
network calls; shells should keep the telemetry check on analytics/telemetry
only. Account data and PGN downloads remain explicit user actions.

Privacy guarantees covered by tests: tokens are never plaintext on disk (only
the OS keyring), sign-out deletes the stored token, sessions serialize without
`accessToken`, and token strings never appear in errors, feedback, logs,
session JSON or `Debug` output. The migration exporter's exclusion of
`sessions` (GPUI-MIGRATION.md) remains in the migration crate/shell; the
session types here make accidental re-export impossible because the token field
is skipped.

## HTTP, retries, rate limiting and cancellation

- `HttpClient` has `send(request, cancel)` and `stream(request, cancel)`.
  `ReqwestHttpClient` implements both with the same reqwest version/features
  as `src-tauri` (`stream`, `blocking`, `json`); `ReqwestHttpClient::no_redirects()`
  builds a no-redirect client for OAuth token exchange (matching the shipping
  `oauth.rs`). `HttpResponse::ok()` matches Fetch `Response.ok` (2xx).
- `NetworkClient` wraps any `HttpClient` and is the default inside
  `AccountsService`. It adds:
  - retry with exponential backoff (`RetryPolicy`: default 3 attempts, 200 ms
    base, 5 s cap; honours numeric `Retry-After`; retries transport/timeout
    errors and 408/425/429/5xx responses);
  - per-host rate limiting (`RateLimitPolicy`: default 100 ms minimum interval;
    `RateLimitPolicy::none()` disables it);
  - cancellation during rate-limit/backoff sleeps.
- `NetworkPolicy::none()` disables retries and throttling for deterministic
  tests. Cancellation is also checked inside `download_file`'s streaming loop
  (`tokio::select!` over `stream.next()` and `cancel.cancelled()`), so cancelling
  mid-download stops reading and leaves no partial file (the file is written
  only after the body is complete, as in the shipping `download_file`).
- OAuth callback server binds `127.0.0.1:0` on first use (never at state
  construction, preserving the 3 original `oauth.rs` tests), validates CSRF
  state in constant time and, on mismatch, replies `authorized` without
  exchanging the code (and keeps waiting), exactly like the shipping app.

## Download catalogs

`ec_accounts::catalog` ports the three React download catalogs without any UI
dependency:

- `fetch_puzzle_catalog(http, cancel)` → `GET https://www.encroissant.org/puzzle_databases`,
  `PuzzleCatalogEntry` (`title`, `description`, `puzzleCount`, `storageSize`,
  `downloadLink`).
- `fetch_database_catalog(http, cancel)` → `GET https://www.encroissant.org/databases`,
  `DatabaseCatalogEntry` (`title`, optional `description`, `game_count`,
  `player_count`, `storage_size`, `downloadLink`).
- `fetch_engine_catalog(http, os, bmi2, cancel)` →
  `GET https://www.encroissant.org/engines?os=<os>&bmi2=<bool>` followed by the
  same `os`/`bmi2` client filter as `useDefaultEngines`;
  `EngineCatalogEntry` (`name`, `version`, `os`, `bmi2`, `image`,
  `downloadLink`, `path`, `elo`, `downloadSize`). `platform_os()` returns the
  exact `@tauri-apps/plugin-os` names (`windows`, `macos`, `linux`, …) and
  `is_bmi2_compatible()` mirrors `src-tauri` (`is_x86_feature_detected!("bmi2")`
  on x86/x86_64, `false` elsewhere).

`CatalogClient::new(http, policy)` wraps an `HttpClient` in the same
`NetworkClient`/`NetworkPolicy` retry/rate-limit wrapper as `AccountsService`;
`NetworkPolicy::none()` is used in tests.

Install helpers (`install_puzzle`, `install_database`, `install_engine`) stream
the download to a hidden temporary file in the destination directory, report
`ProgressEvent`s under the React ids (`puzzle_db_<n>`, `db_<n>`, `engine_<n>`)
and only rename on success. Existing targets return `CatalogError::TargetExists`
and are never overwritten; cancel/failure removes the temporary file. Puzzles
and databases install to `<dir>/<title>.duckdb`. Engine archives (`.zip`,
`.tar`, `.tar.gz`, detected with the URL query/fragment stripped like
`download_file`) are extracted into a temporary staging directory inside
`engines_dir`, preflighted so no destination file is overwritten, then merged
into `engines_dir`; plain engine downloads rename to the URL filename. The
binary at `engines_dir.join(engine.path split on '/')` is chmod `0755` on Unix
(no-op elsewhere) and returned, matching Tauri `set_file_as_executable` and
React's `join(enginesDir, ...engine.path.split("/"))`. Unsafe relative paths
(`..`, absolute) are rejected.

## Files

| File                                                                          | Contents                                                                                                                                  |
| ----------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `src/service.rs`                                                              | `AccountsService`, builder options, OAuth/session/credential helpers, explorer and download wiring                                        |
| `src/oauth.rs`                                                                | `AuthState`, `LichessOAuthConfig`, `PendingLichessAuth`, PKCE/CSRF, loopback callback server, token exchange                              |
| `src/credentials.rs`                                                          | `CredentialStore`, `InMemoryCredentialStore`, `KeyringCredentialStore`, `AccountProvider`                                                 |
| `src/http.rs`                                                                 | `HttpHeaders`, `HttpRequest`, `HttpResponse`, `HttpStream`, `HttpClient`, `ReqwestHttpClient`, `NetworkClient`, retry/rate-limit policies |
| `src/feedback.rs`, `src/ports.rs`                                             | `FeedbackSink`/messages, `LogSink`, `ProgressSink`/`ProgressEvent`/`channel_sink`, file and Lichess download ports                        |
| `src/secret.rs`, `src/cancel.rs`, `src/error.rs`                              | Redacted `AccessToken`, `CancelToken`, `AccountsError`/`HttpError`                                                                        |
| `src/models.rs`                                                               | Lichess/Chess.com account, session, result and report DTOs                                                                                |
| `src/accounts.rs`                                                             | Account/archive adapters, lookup/download use cases, `FileLichessDownloadPort`                                                            |
| `src/network.rs`                                                              | TCN decoder, Chess.com/Lichess game adapters, `getGameFromUrl`                                                                            |
| `src/lichess.rs`                                                              | Explorer query builders/options validation/defaults, `ExplorerOpening`, explorer/tablebase/FIDE/cloud-eval HTTP                           |
| `src/explorer.rs`                                                             | `ExplorerClient`, endpoint/URL builders, response parser, `ExplorerError`, TTL/LRU cache policy                                           |
| `src/download.rs`                                                             | Streaming `download_file`, archive detection/extraction, `unzip_file`, `extract_archive_file`                                             |
| `src/catalog.rs`                                                              | Puzzle/database/engine catalog fetch DTOs, platform/BMI2 helpers, safe temp-file install helpers and `CatalogClient`                      |
| `src/opening.rs`                                                              | Pure `get_opening` FEN walker + `OpeningTreeNode`/`OpeningLookupPort`                                                                     |
| `src/headers.rs`, `src/lib.rs`                                                | `apiHeaders`/user-agent helpers and re-exports                                                                                            |
| `fixtures/*`                                                                  | Recorded JSON/HTML fixtures copied from the TS tests or fetched once from the live explorer                                               |
| `tests/{accounts,network,service,catalog,explorer}.rs`, `tests/common/mod.rs` | Ported TS cases + OAuth/reqwest/retry/cancellation/service, catalog install and explorer client/cache/error integration tests             |

## Tests

Run from the repository root using the shared build settings:

```sh
NUM_JOBS=1 RUSTC_WRAPPER=/tmp/opencode/link.py \
CARGO_TARGET_DIR=/tmp/opencode/tauri-target CARGO_PROFILE_DEV_DEBUG=0 \
/root/.cargo/bin/cargo test -j1 --locked --manifest-path crates/ec-accounts/Cargo.toml
```

Result: **135 passed, 1 ignored** (ignored: `credentials::tests::keyring_store_roundtrip`,
requires an unlocked OS credential store). Coverage includes:

- Explorer tests (`tests/explorer.rs`, plus unit tests in `src/explorer.rs`):
  React query/URL parity (including `/player` selection and encoding), real
  masters start-position fixture (`explorer_masters_startpos.json`), real-shaped
  Lichess fixture (`explorer_lichess_startpos.json`; live `/lichess` returned
  401 without a token, saved as `explorer_lichess_401.html`), response
  parsing of moves/openings/topGames/recentGames, bearer token and User-Agent
  headers, 429 `Retry-After` hint, 401, 5xx, network-disabled/transport/timeout/
  cancellation/invalid-JSON mapping, whole-body `/player` JSON parsing, URL
  cache hits, no caching of errors, TTL expiry, LRU eviction, and cache-disable.

- Catalog integration tests (`tests/catalog.rs`): real puzzle/database/engine
  catalog JSON shapes, exact URLs (`os`/`bmi2` query + client filter), progress
  events, temp-file rename and cleanup, no-overwrite `TargetExists`, archive
  extraction with 0755 binary, plain engine binary, traversal rejection, and
  mid-stream cancel leaving no partial file.

- All cases from `src/application/accounts/{downloadGames,lookupAccount}.test.ts`,
  `src/adapters/network-accounts/{lichessAccount,chessComAccount,chessComDownload}.test.ts`,
  `src/application/network-imports/getGameFromUrl.test.ts`,
  `src/adapters/network-imports/{lichessGame,chessComGame,tcn}.test.ts`,
  `src/adapters/tauri/{accountDownloads,networkHttp,openingLookup}.test.ts`,
  `src/utils/tests/lichessExplorer.test.ts`, and the account/explorer/tablebase/FIDE
  helpers from `src/utils/lichess/tests/api.test.ts` and `chess.com/tests/api.test.ts`;
  3 original `src-tauri/src/oauth.rs` tests; 5 `archive_kind` tests from `fs.rs`.
- Local Tokio TCP mock server tests: real `ReqwestHttpClient` GET with headers;
  OAuth authorization URL (PKCE S256, `preference:read`, `username`), callback
  flow against a local token endpoint (asserts form body, redirect URI, client
  id, PKCE verifier→challenge, `"authorized"` response, token result), CSRF
  mismatch ignored without exchange, and cancellation stopping the callback
  server.
- Service tests: sign-in via OAuth callback stores token in
  `InMemoryCredentialStore`, session JSON/Debug redaction, sign-out deletes the
  token, stored-token refresh, retry of 503 + transport failure until 200,
  retry exhaustion, cancel during backoff, incremental archive download to the
  databases file, Lichess download to file with token/progress, and
  `download_file` chunk progress + mid-stream cancellation leaving no partial
  file.
- Clippy: `cargo clippy -j1 --all-targets -- -D warnings` is clean;
  `cargo fmt --check` is clean; `cargo tree` contains no `tauri`, `specta` or
  `gpui`.

## What differs from the TypeScript/Rust shipping code, and why

1. **Retry/backoff and rate limiting are new.** The TS adapters have no retry
   or throttling. `NetworkClient` adds them (defaults above) to satisfy the
   Phase 3 requirement and the acceptance scenario "retry a failed request and
   sign out". They are configurable; `NetworkPolicy::none()` reproduces the
   old single-attempt behaviour for tests. Retry-After is honoured for 429/5xx.
2. **`download_file` now errors on non-2xx responses.** `src-tauri/src/fs.rs`
   wrote the response body even for 4xx/5xx; the port returns
   `HttpError::Status` instead so failed token/account downloads are not saved
   as PGN. Chunk streaming, Bearer header, progress percentages, finalize
   event and archive extraction are otherwise preserved.
3. **OAuth token exchange uses the injected `HttpClient`.** PKCE/URL generation
   still uses `oauth2 = 5.0.0` (default features disabled to avoid pulling its
   reqwest copy), but the token POST is a form-encoded request through the
   trait so it is testable and mockable. It sends the same parameters
   (`grant_type`, `code`, `redirect_uri`, `client_id`, `code_verifier`) and
   headers; the shipping `oauth.rs` unwrapped token-exchange errors (panic in
   the server task), whereas this port returns an `AccountsError::OAuth` and
   replies HTTP 500. The callback server is a small Tokio TCP HTTP/1.1 server
   instead of axum (no axum dependency); it still responds `authorized` to CSRF
   mismatches and keeps listening. Production OAuth should use
   `ReqwestHttpClient::no_redirects()` as in the shipping token client.
4. **Schema validation uses serde instead of zod.** Chess.com stats/games
   require the same core fields; `details` on invalid responses is the serde
   error string instead of a zod error string (tests only require a string).
   `ChessComStats` numbers are `f64` (JS `number`). Lichess accounts are cast as
   in TS but have serde defaults for every non-required field so partial
   fixtures and API versions parse; malformed JSON still propagates as an error.
5. **Dates in Chess.com archive filtering** use `chrono::Local` and the same
   "start of local month" comparison as JS `Date` (YYYY/MM parsed with
   `parseInt`-like leading digits; unparseable archives are filtered out like
   `NaN >= date` being false).
6. **Chess.com game PGN generation** uses `shakmaty` for SAN legal-move
   generation after the same TCN decoding; headers are sorted (BSD `BTreeMap`)
   rather than preserving JSON object insertion order and the game ends with
   `*` like chessops `makePgn`. The TS tests only assert `[Event "Sample"]`
   and `1. e4 e5`. Invalid TCN/JSON still propagates as an error (no
   `invalid_response`), matching the TS rejections.
7. **`convertToNormalized` and `getBestMoves` are not ported.** `convertToNormalized`
   needs the editable PGN tree and `NormalizedGame` DTO (owned by
   `ec-domain`/`ec-db`); `getBestMoves` is analysis orchestration (UCI/FEN
   normalization) while `get_cloud_evaluation` provides the raw HTTP fetch.
   Everything else in `src/utils/lichess/api.tsx` that is account/network
   related is ported.
8. **`openingLookup.ts` is split from the Tauri command.** `get_opening` only
   walks FENs and delegates to `OpeningLookupPort`; the shell adapter
   implements the port with `ec_db::opening::get_opening_from_fens`. Lookup
   failures return `""` like the TS code.
9. **`openingLookup` / `networkHttp` Tauri adapters** are represented by
   traits instead of `commands.getOpeningFromFens` / `@tauri-apps/plugin-http`;
   the reqwest client is tested against a local TCP server. Logging is through
   `LogSink` rather than `@tauri-apps/plugin-log`.
10. **`AccountsService` sessions** carry an in-memory `access_token` for the
    active session but never serialize it; persistent storage is exclusively
    `CredentialStore`. The TS app persisted `sessions` (including token) in
    `localStorage`; this crate intentionally diverges per GPUI-MIGRATION.md
    ("tokens must NOT be exported, use OS credential store").
11. **`ExplorerClient` adds explicit caching, error variants and an offline
    switch.** React uses SWR (`swr/immutable`) keyed by the panel state object
    (which includes the token) and keeps no TTL; `ExplorerClient` keys the
    cache by request URL only (never storing the token), defaults to a 3 h TTL
    matching explorer `Cache-Control`, and exposes LRU capacity/TTL/disable
    controls. React throws plain `Error("Failed to fetch …")` for all non-2xx;
    `ExplorerError` splits 429 (with `Retry-After` hint), 401, other statuses,
    transport, cancellation, invalid JSON and policy-disabled network while
    preserving the same base display strings for non-special statuses.
    `with_network_enabled(false)` is new for the GPUI offline policy. React's
    `res.json()` whole-body `/player` parsing is preserved (no NDJSON
    last-line handling existed in React).

## Follow-up: wire the shells

### Tauri (`src-tauri/`)

1. Add `ec-accounts = { path = "../crates/ec-accounts" }` to
   `src-tauri/Cargo.toml`. Add `impl From<ec_accounts::AccountsError> for
   crate::error::Error` (either a transparent variant or a string variant);
   keep `Error`'s serde-as-string impl so commands/bindings stay unchanged.
2. Add a tiny `TauriAccountProgressSink` implementing
   `ec_accounts::ProgressSink` in `src-tauri/src/`: on each
   `ProgressEvent { id, progress, finished }`, update the existing
   `progress_state`/`ec_db::ProgressStore` (so `get_progress`/`clear_progress`
   keep working) and emit the existing `ProgressEvent { id, progress, finished }`
   payload as the `progress-event` Tauri event (same as `update_progress` in
   `src-tauri/src/progress.rs`). Implement `LogSink` with `log::info`/`log::error`
   and `FeedbackSink` mapping `FeedbackMessage` onto the existing frontend
   notification/feedback event.
3. In `.setup`, resolve the databases directory (`getDatabasesDir` equivalent
   used by `tauriAccountFiles`, e.g. app data dir + `databases`) and construct
   `AccountsService::new(Arc::new(ReqwestHttpClient::new()),
   Arc::new(KeyringCredentialStore::new()), databases_dir)` with user agent
   version, plus `with_progress(...)`, `with_log(...)`, `with_feedback(...)`.
   Store `accounts: AccountsService` in `AppState` (replace `auth: AuthState`).
   Keep the existing `AppState` construction side-effect free: the OAuth
   callback port is bound only when `start_lichess_auth` runs.
4. Turn `oauth::authenticate(username, state, app)` into a thin wrapper over
   `state.accounts.start_lichess_auth(&username, fresh_cancel).await`:
   `app.opener().open_url(pending.auth_url(), None::<&str>)?;` then spawn on
   `tauri::async_runtime` to await `pending.wait()` (or
   `state.accounts.complete_lichess_auth(pending, &cancel)`), then emit the
   existing `"access_token"` event only if the React UI still expects it.
   The token is stored through `sign_in_with_lichess_token` (OS keyring);
   do not persist `access_token` into `localStorage`/migration exports. For the
   shipping React UI, either keep emitting `"access_token"` for compatibility
   and strip it from `sessionsAtom` persistence, or update `Accounts.tsx` to
   call `load_lichess_session`/an account-event command that returns a
   token-free session. Delete the old `src-tauri/src/oauth.rs` server/state
   code and re-export the command signature `authenticate(username) -> Result<(), Error>`
   unchanged so `src/bindings/generated.ts` and the bindings freshness test stay
   green.
5. Replace `fs::download_file` with a thin `#[tauri::command]` wrapper calling
   `state.accounts.download_file(&id, &url, &path, token.as_ref(),
   finalize.unwrap_or(true), total_size.map(u64::from), &fresh_cancel).await`.
   Keep the argument names/order/types (`id`, `url`, `path`, `token`,
   `finalize`, `total_size`) and generate `ProgressEvent`s through the sink
   above; `progress_state` updates must happen before the event is emitted to
   match `update_progress`.
6. `get_opening_from_fens` already delegates to `ec_db::opening`; no change.
   If React account downloads are moved from TS `plugin-http`/`plugin-fs` to
   Rust commands later, expose `download_file` (already present) and add
   commands for `lookup_*_account`, `download_chess_com_games`,
   `download_lichess_games`, `get_game_from_url`, `get_lichess_games`,
   `get_master_games`, `get_fide_player`, `get_tablebase_info` returning the
   serde DTOs in `ec-accounts::models`. Keep `src/bindings/generated.ts` fresh
   and run `cargo test` in `src-tauri`.

### GPUI (`apps/ec-gpui/`)

1. Add `ec-accounts = { path = "../../crates/ec-accounts" }`. Own an
   `AccountsService` (cheap to clone) on the app's Tokio runtime using
   `Arc::new(ReqwestHttpClient::new())` (or a separate
   `ReqwestHttpClient::no_redirects()` for OAuth if you split token
   exchange), `Arc::new(KeyringCredentialStore::new())` in production and
   `InMemoryCredentialStore` in tests, the databases directory, and a bounded
   progress channel via `ec_accounts::channel_sink(capacity)`.
2. Build the Accounts page (parity checklist row 8):
   - Account cards/empty/error states and the add-account modal (website
     Lichess/Chess.com, username, player alias, Lichess "login with browser"
     checkbox). Store sessions (`LichessSession`, `ChessComSession`, `Session`)
     in the workspace entity without persisting tokens; render Lichess perfs
     (bullet/blitz/rapid/classical ratings/prog and total games), Chess.com
     `get_stats`, badges for authenticated Lichess, last-update date and
     downloaded/total progress.
   - Lichess browser sign-in: call
     `service.start_lichess_auth(username, cancel.clone()).await`, open
     `pending.auth_url()` with the platform URL opener, dispatch
     `service.complete_lichess_auth(pending, &cancel)` (or `pending.wait()` +
     `sign_in_with_lichess_token`) on Tokio, and update the session from the
     returned token-free `LichessSession`. Support manual token/username
     lookup via `lookup_lichess_account` and public Chess.com via
     `lookup_chess_com_account`; surface `AccountsError`/`FeedbackMessage`s.
     On cancel/drop, `PendingLichessAuth` aborts the callback server.
   - Ratings/personal-card panels: refresh via `load_lichess_session` /
     `lookup_chess_com_account`; opening explorer via
     `service.get_lichess_games` / `get_master_games` (pass stored token from
     `service.lichess_token(username)`); opening name via `get_opening` with an
     `OpeningLookupPort` backed by `ec_db::opening::get_opening_from_fens`;
     FIDE lookup via `service.get_fide_player`; tablebase via
     `service.get_tablebase_info`.
   - Download games: read the latest game date from `ec_db` (games sorted by
     date desc, page size 1) and pass it as `timestamp_ms`; call
     `service.download_chess_com_games(username, timestamp, &cancel)` or
     `service.download_lichess_games(username, timestamp, remaining_games,
     token.as_ref(), &cancel)`. Drive progress UI from the `ProgressSink`
     channel (`chesscom_{username}`/`lichess_{username}`, `finished`). Then
     import the resulting `report.path`/`report.pgn` via
     `ec_db::DbService::convert_pgn(vec![path], db_path, timestamp_ms.map(|t| (t / 1000) as i32),
     title, None, progress, cancel)` and `delete_empty_games`, and emit a final
     `{ id: "{type}_{title}", progress: 100, finished: true }` progress event as
     `AccountCard.tsx` does. On `AccountsError::Cancelled` keep the existing
     file/db consistent and clear the busy state.
   - Sign out: call `service.sign_out_lichess(username)` (or `sign_out`) and
     remove the session; verify `lichess_token(username)` is `None`.
3. Privacy verification: keep the telemetry preference applied only to
   analytics (matching TS); do not gate Lichess/Chess.com imports on it. Verify
   tokens are never serialized in sessions/migration snapshots, never appear in
   logs/errors/Debug, and sign-out deletes the keyring entry. On Linux handle
   `AccountsError::Credential` (locked/missing Secret Service) with a clear
   error prompt.
4. Interaction tests: use `InMemoryCredentialStore`, a mock `HttpClient` (or
   local Tokio TCP mock server as in `tests/service.rs`) and a temp databases
   dir to exercise: sign in → OAuth callback → import Lichess and Chess.com
   games → retry a failed request (scripted 503/transport failure then success)
   → sign out; verify privacy preferences/token redaction and cancellation.

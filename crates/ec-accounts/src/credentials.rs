//! Credential storage abstraction and OS implementation.
//!
//! OAuth access tokens are persisted through [`CredentialStore`]. Production
//! shells use [`KeyringCredentialStore`], which maps entries onto the macOS
//! Keychain, Windows Credential Manager, or Linux Secret Service via the
//! pure-Rust `zbus` Secret Service backend of the `keyring` crate. Tests use
//! [`InMemoryCredentialStore`].

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use crate::error::AccountsError;
use crate::secret::AccessToken;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccountProvider {
    Lichess,
    ChessCom,
}

impl AccountProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            AccountProvider::Lichess => "lichess",
            AccountProvider::ChessCom => "chesscom",
        }
    }
}

/// Key used in the OS credential store, e.g. `lichess:alice`.
pub fn credential_key(provider: AccountProvider, username: &str) -> String {
    format!("{}:{}", provider.as_str(), username)
}

/// Persists per-account OAuth tokens. Implementations must never log or
/// include tokens in `Debug` output.
pub trait CredentialStore: Send + Sync {
    fn set_token(
        &self,
        provider: AccountProvider,
        username: &str,
        token: &AccessToken,
    ) -> Result<(), AccountsError>;

    fn get_token(
        &self,
        provider: AccountProvider,
        username: &str,
    ) -> Result<Option<AccessToken>, AccountsError>;

    fn delete_token(&self, provider: AccountProvider, username: &str) -> Result<(), AccountsError>;
}

/// In-memory token store for tests and ephemeral sessions.
#[derive(Clone, Default)]
pub struct InMemoryCredentialStore {
    tokens: Arc<Mutex<HashMap<(AccountProvider, String), AccessToken>>>,
}

impl InMemoryCredentialStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.tokens.lock().expect("credential lock poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for InMemoryCredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryCredentialStore")
            .field("entries", &self.len())
            .finish_non_exhaustive()
    }
}

impl CredentialStore for InMemoryCredentialStore {
    fn set_token(
        &self,
        provider: AccountProvider,
        username: &str,
        token: &AccessToken,
    ) -> Result<(), AccountsError> {
        self.tokens
            .lock()
            .expect("credential lock poisoned")
            .insert((provider, username.to_string()), token.clone());
        Ok(())
    }

    fn get_token(
        &self,
        provider: AccountProvider,
        username: &str,
    ) -> Result<Option<AccessToken>, AccountsError> {
        Ok(self
            .tokens
            .lock()
            .expect("credential lock poisoned")
            .get(&(provider, username.to_string()))
            .cloned())
    }

    fn delete_token(&self, provider: AccountProvider, username: &str) -> Result<(), AccountsError> {
        self.tokens
            .lock()
            .expect("credential lock poisoned")
            .remove(&(provider, username.to_string()));
        Ok(())
    }
}

/// OS credential-store implementation backed by the `keyring` crate.
///
/// The `keyring` `v1` feature enables the macOS Keychain, Windows Credential
/// Manager and the pure-Rust zbus Secret Service store on Linux/BSD, so no
/// system libdbus/OpenSSL development packages are required.
#[derive(Clone)]
pub struct KeyringCredentialStore {
    service: String,
}

impl KeyringCredentialStore {
    pub const DEFAULT_SERVICE: &'static str = crate::brand::KEYRING_SERVICE_NAME;

    pub fn new() -> Self {
        Self::with_service(Self::DEFAULT_SERVICE)
    }

    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    fn entry(
        &self,
        provider: AccountProvider,
        username: &str,
    ) -> Result<keyring::Entry, AccountsError> {
        keyring::Entry::new(&self.service, &credential_key(provider, username))
            .map_err(|error| AccountsError::Credential(error.to_string()))
    }
}

impl Default for KeyringCredentialStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for KeyringCredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyringCredentialStore")
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

impl CredentialStore for KeyringCredentialStore {
    fn set_token(
        &self,
        provider: AccountProvider,
        username: &str,
        token: &AccessToken,
    ) -> Result<(), AccountsError> {
        self.entry(provider, username)?
            .set_password(token.expose_secret())
            .map_err(|error| AccountsError::Credential(error.to_string()))
    }

    fn get_token(
        &self,
        provider: AccountProvider,
        username: &str,
    ) -> Result<Option<AccessToken>, AccountsError> {
        match self.entry(provider, username)?.get_password() {
            Ok(secret) => Ok(Some(AccessToken::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(AccountsError::Credential(error.to_string())),
        }
    }

    fn delete_token(&self, provider: AccountProvider, username: &str) -> Result<(), AccountsError> {
        match self.entry(provider, username)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(AccountsError::Credential(error.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_store_roundtrips_and_deletes_tokens() {
        let store = InMemoryCredentialStore::new();
        let token = AccessToken::new("secret-token");
        assert!(store
            .get_token(AccountProvider::Lichess, "alice")
            .unwrap()
            .is_none());

        store
            .set_token(AccountProvider::Lichess, "alice", &token)
            .unwrap();
        assert_eq!(
            store
                .get_token(AccountProvider::Lichess, "alice")
                .unwrap()
                .unwrap()
                .expose_secret(),
            "secret-token"
        );
        assert!(store
            .get_token(AccountProvider::ChessCom, "alice")
            .unwrap()
            .is_none());

        store
            .delete_token(AccountProvider::Lichess, "alice")
            .unwrap();
        assert!(store
            .get_token(AccountProvider::Lichess, "alice")
            .unwrap()
            .is_none());
        assert!(store.is_empty());
    }

    #[test]
    fn credential_key_formats_provider_and_username() {
        assert_eq!(
            credential_key(AccountProvider::Lichess, "alice"),
            "lichess:alice"
        );
        assert_eq!(
            credential_key(AccountProvider::ChessCom, "Bob"),
            "chesscom:Bob"
        );
    }

    #[test]
    fn debug_output_redacts_stored_tokens() {
        let store = InMemoryCredentialStore::new();
        store
            .set_token(
                AccountProvider::Lichess,
                "alice",
                &AccessToken::new("secret-token"),
            )
            .unwrap();
        let debug = format!("{store:?} {:?}", KeyringCredentialStore::new());
        assert!(!debug.contains("secret-token"));
        assert!(format!("{store:?}").contains("entries: 1"));
    }

    #[test]
    #[ignore = "requires an unlocked OS credential store (Keychain/Credential Manager/Secret Service)"]
    fn keyring_store_roundtrip() {
        let store = KeyringCredentialStore::with_service(
            "io.github.martinotten.kingfisher-chess.accounts.test",
        );
        let token = AccessToken::new("ec-accounts-keyring-test-token");
        store
            .set_token(AccountProvider::Lichess, "roundtrip", &token)
            .unwrap();
        let loaded = store
            .get_token(AccountProvider::Lichess, "roundtrip")
            .unwrap()
            .expect("token should be stored");
        assert_eq!(loaded.expose_secret(), token.expose_secret());
        store
            .delete_token(AccountProvider::Lichess, "roundtrip")
            .unwrap();
        assert!(store
            .get_token(AccountProvider::Lichess, "roundtrip")
            .unwrap()
            .is_none());
    }
}

//! Redacted secret wrapper for OAuth access tokens.
//!
//! Tokens are only persisted through [`crate::CredentialStore`] (the OS
//! credential store in production). They must never appear in `Debug` output,
//! logs, error messages or serialized sessions.

use std::fmt;

/// An OAuth access token whose `Debug` and `Display` implementations redact
/// the secret. Call [`AccessToken::expose_secret`] only at the transport or
/// credential-store boundary.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessToken(String);

impl AccessToken {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Reveals the token for an Authorization header or credential store write.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// True when the token is empty (matching JavaScript's truthiness check on
    /// `input.token`).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken(<redacted>)")
    }
}

impl fmt::Display for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl From<String> for AccessToken {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for AccessToken {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_and_display_redact_the_secret() {
        let token = AccessToken::new("super-secret-token");
        assert_eq!(token.expose_secret(), "super-secret-token");
        assert_eq!(format!("{token:?}"), "AccessToken(<redacted>)");
        assert_eq!(format!("{token}"), "<redacted>");
        assert!(!format!("{token:?} {token}").contains("super-secret-token"));
    }
}

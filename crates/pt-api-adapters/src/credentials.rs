//! Controlled per-site credential slot reader backed by host-encrypted `sealed_state`.
//!
//! Zero plaintext cookies, API keys, passkeys, or tokens are embedded in source code or logs.
//! Every search loads strictly the single site's `pt.<site_id>.credentials` slot (plus optional
//! `pt.global.user_agent`), validates against header/control-character injection, redacts `Debug`
//! output, and zeroizes all secret bytes on drop.

use crate::sealed_state::{SealedStateBackend, SealedStateError};
use serde::Deserialize;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Controlled global optional User-Agent override slot.
pub const SLOT_GLOBAL_USER_AGENT: &str = "pt.global.user_agent";

/// Default compliant neutral User-Agent when no custom User-Agent slot is configured.
pub const DEFAULT_PLUGIN_USER_AGENT: &str = concat!(
    "LanDrive-PT-API-Adapters/",
    env!("CARGO_PKG_VERSION"),
    " (managed-native-process)"
);

const MAX_SLOT_JSON_BYTES: usize = 8192;
const MAX_KEY_BYTES: usize = 512;
const MAX_COOKIE_BYTES: usize = 4096;
const MAX_USER_AGENT_BYTES: usize = 512;

/// Returns the canonical host `sealed_state` slot key for `site_id`.
pub fn site_credential_slot_key(site_id: &str) -> String {
    format!("pt.{site_id}.credentials")
}

/// Wire JSON layout stored inside each host-encrypted `pt.<site_id>.credentials` slot.
#[derive(Default, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RawSiteCredentials {
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    cookie: Option<String>,
    #[serde(default)]
    csrf_token: Option<String>,
    #[serde(default)]
    passkey: Option<String>,
    #[serde(default)]
    uid: Option<String>,
    #[serde(default)]
    user_agent: Option<String>,
}

/// In-memory credential bundle for one PT site loaded strictly from `sealed_state`.
///
/// # Security
/// - Implements [`ZeroizeOnDrop`] so secret bytes are scrubbed from memory on drop.
/// - Custom [`fmt::Debug`] emits only `[REDACTED]` markers, never secret contents.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct SiteCredentials {
    api_key: Option<String>,
    token: Option<String>,
    cookie: Option<String>,
    csrf_token: Option<String>,
    passkey: Option<String>,
    uid: Option<String>,
    user_agent: Option<String>,
}

impl fmt::Debug for SiteCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteCredentials")
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("cookie", &self.cookie.as_ref().map(|_| "[REDACTED]"))
            .field(
                "csrf_token",
                &self.csrf_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("passkey", &self.passkey.as_ref().map(|_| "[REDACTED]"))
            .field("uid", &self.uid.as_ref().map(|_| "[REDACTED]"))
            .field("user_agent", &self.user_agent.as_ref().map(|_| "[SET]"))
            .finish()
    }
}

/// Errors produced when reading or validating controlled credential slots.
#[derive(Debug, thiserror::Error)]
pub enum CredentialLoadError {
    #[error("failed reading sealed_state credential slot: {0}")]
    SealedState(#[from] SealedStateError),
    #[error("credential slot '{slot}' contains invalid or unsafe value")]
    InvalidSlotValue { slot: String },
}

impl SiteCredentials {
    /// Checks strictly whether `slot` contains at least one credential without issuing a
    /// redundant `pt.global.user_agent` RPC callback (used by presence-only health checks).
    ///
    /// # Errors
    /// Propagates host `sealed_state` I/O errors or rejects malformed/control-char slot values.
    pub fn has_slot_credential<S: SealedStateBackend + ?Sized>(
        state: &mut S,
        slot: &str,
    ) -> Result<bool, CredentialLoadError> {
        let Some(entry) = state.get(slot)? else {
            return Ok(false);
        };
        if entry.bytes.len() > MAX_SLOT_JSON_BYTES {
            return Err(CredentialLoadError::InvalidSlotValue {
                slot: slot.to_owned(),
            });
        }
        let raw: RawSiteCredentials = serde_json::from_slice(&entry.bytes).map_err(|_| {
            CredentialLoadError::InvalidSlotValue {
                slot: slot.to_owned(),
            }
        })?;
        let creds = Self {
            api_key: validate_opt(raw.api_key.as_deref(), MAX_KEY_BYTES, slot)?,
            token: validate_opt(raw.token.as_deref(), MAX_KEY_BYTES, slot)?,
            cookie: validate_opt(raw.cookie.as_deref(), MAX_COOKIE_BYTES, slot)?,
            csrf_token: validate_opt(raw.csrf_token.as_deref(), MAX_KEY_BYTES, slot)?,
            passkey: validate_opt(raw.passkey.as_deref(), MAX_KEY_BYTES, slot)?,
            uid: validate_opt(raw.uid.as_deref(), MAX_KEY_BYTES, slot)?,
            user_agent: validate_opt(raw.user_agent.as_deref(), MAX_USER_AGENT_BYTES, slot)?,
        };
        Ok(creds.has_any_credential())
    }

    /// Checks strictly whether `pt.<site_id>.credentials` contains at least one credential without
    /// issuing a redundant `pt.global.user_agent` RPC callback (used by presence-only health checks).
    ///
    /// # Errors
    /// Propagates host `sealed_state` I/O errors or rejects malformed/control-char slot values.
    pub fn has_site_credential<S: SealedStateBackend + ?Sized>(
        state: &mut S,
        site_id: &str,
    ) -> Result<bool, CredentialLoadError> {
        let slot = site_credential_slot_key(site_id);
        Self::has_slot_credential(state, &slot)
    }

    /// Least-privilege loader for a single declarative `slot`: reads ONLY `slot` and optional
    /// `pt.global.user_agent`.
    ///
    /// # Errors
    /// Propagates host `sealed_state` I/O errors or rejects malformed/control-char slot values.
    pub fn load_for_slot<S: SealedStateBackend + ?Sized>(
        state: &mut S,
        slot: &str,
    ) -> Result<Self, CredentialLoadError> {
        let mut creds = if let Some(entry) = state.get(slot)? {
            if entry.bytes.len() > MAX_SLOT_JSON_BYTES {
                return Err(CredentialLoadError::InvalidSlotValue {
                    slot: slot.to_owned(),
                });
            }
            let raw: RawSiteCredentials = serde_json::from_slice(&entry.bytes).map_err(|_| {
                CredentialLoadError::InvalidSlotValue {
                    slot: slot.to_owned(),
                }
            })?;
            Self {
                api_key: validate_opt(raw.api_key.as_deref(), MAX_KEY_BYTES, slot)?,
                token: validate_opt(raw.token.as_deref(), MAX_KEY_BYTES, slot)?,
                cookie: validate_opt(raw.cookie.as_deref(), MAX_COOKIE_BYTES, slot)?,
                csrf_token: validate_opt(raw.csrf_token.as_deref(), MAX_KEY_BYTES, slot)?,
                passkey: validate_opt(raw.passkey.as_deref(), MAX_KEY_BYTES, slot)?,
                uid: validate_opt(raw.uid.as_deref(), MAX_KEY_BYTES, slot)?,
                user_agent: validate_opt(raw.user_agent.as_deref(), MAX_USER_AGENT_BYTES, slot)?,
            }
        } else {
            Self::default()
        };

        if creds.user_agent.is_none()
            && let Some(ua_entry) = state.get(SLOT_GLOBAL_USER_AGENT)?
        {
            if ua_entry.bytes.len() > MAX_USER_AGENT_BYTES {
                return Err(CredentialLoadError::InvalidSlotValue {
                    slot: SLOT_GLOBAL_USER_AGENT.to_owned(),
                });
            }
            let text =
                Zeroizing::new(String::from_utf8(ua_entry.bytes.to_vec()).map_err(|_| {
                    CredentialLoadError::InvalidSlotValue {
                        slot: SLOT_GLOBAL_USER_AGENT.to_owned(),
                    }
                })?);
            creds.user_agent = validate_opt(
                Some(text.as_str()),
                MAX_USER_AGENT_BYTES,
                SLOT_GLOBAL_USER_AGENT,
            )?;
        }

        Ok(creds)
    }

    /// Least-privilege loader for a single `site_id`: reads ONLY `pt.<site_id>.credentials`
    /// and optional `pt.global.user_agent`.
    ///
    /// # Errors
    /// Propagates host `sealed_state` I/O errors or rejects malformed/control-char slot values.
    pub fn load_for_site<S: SealedStateBackend + ?Sized>(
        state: &mut S,
        site_id: &str,
    ) -> Result<Self, CredentialLoadError> {
        let slot = site_credential_slot_key(site_id);
        Self::load_for_slot(state, &slot)
    }

    /// Returns `true` if any credential material (`api_key`, `token`, `cookie`, `passkey`) is present.
    pub fn has_any_credential(&self) -> bool {
        self.api_key.is_some()
            || self.token.is_some()
            || self.cookie.is_some()
            || self.passkey.is_some()
    }

    /// Returns the API key if populated.
    pub fn api_key(&self) -> Option<&str> {
        self.api_key.as_deref()
    }

    /// Returns the bearer/session token if populated (falling back to `api_key` when appropriate).
    pub fn token_or_api_key(&self) -> Option<&str> {
        self.token.as_deref().or(self.api_key.as_deref())
    }

    /// Returns the session cookie if populated.
    pub fn cookie(&self) -> Option<&str> {
        self.cookie.as_deref()
    }

    /// Returns the optional CSRF token header value.
    pub fn csrf_token(&self) -> Option<&str> {
        self.csrf_token.as_deref()
    }

    /// Returns the optional passkey value.
    pub fn passkey(&self) -> Option<&str> {
        self.passkey.as_deref()
    }

    /// Returns the optional user ID value.
    pub fn uid(&self) -> Option<&str> {
        self.uid.as_deref()
    }

    /// Returns the effective User-Agent header value (site slot, global slot, or neutral default).
    pub fn effective_user_agent(&self) -> &str {
        self.user_agent
            .as_deref()
            .unwrap_or(DEFAULT_PLUGIN_USER_AGENT)
    }
}

fn validate_opt(
    raw: Option<&str>,
    max_bytes: usize,
    slot: &str,
) -> Result<Option<String>, CredentialLoadError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.len() > max_bytes || val.chars().any(char::is_control) {
        return Err(CredentialLoadError::InvalidSlotValue {
            slot: slot.to_owned(),
        });
    }
    let trimmed = val.trim();
    Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealed_state::{MemorySealedState, SealedValue};
    use serde_json::json;

    #[derive(Default)]
    struct SpySealedState {
        inner: MemorySealedState,
        read_keys: Vec<String>,
    }

    impl SealedStateBackend for SpySealedState {
        fn get(&mut self, key: &str) -> Result<Option<SealedValue>, SealedStateError> {
            self.read_keys.push(key.to_owned());
            self.inner.get(key)
        }

        fn put(
            &mut self,
            key: &str,
            value: &[u8],
            expected_revision: Option<u64>,
        ) -> Result<u64, SealedStateError> {
            self.inner.put(key, value, expected_revision)
        }

        fn delete(&mut self, key: &str) -> Result<bool, SealedStateError> {
            self.inner.delete(key)
        }
    }

    #[test]
    fn least_privilege_loads_single_site_slot_and_redacts_debug() {
        let mut spy = SpySealedState::default();
        let mteam_blob = serde_json::to_vec(&json!({ "api_key": "k-demo-1" })).unwrap();
        let zhuque_blob = serde_json::to_vec(&json!({ "cookie": "c-demo-2" })).unwrap();
        spy.put("pt.mteam.credentials", &mteam_blob, None).unwrap();
        spy.put("pt.zhuque.credentials", &zhuque_blob, None)
            .unwrap();

        let creds = SiteCredentials::load_for_site(&mut spy, "mteam").unwrap();
        assert_eq!(
            spy.read_keys,
            vec!["pt.mteam.credentials", SLOT_GLOBAL_USER_AGENT]
        );
        assert_eq!(creds.api_key(), Some("k-demo-1"));
        assert!(creds.cookie().is_none());
        assert_eq!(creds.effective_user_agent(), DEFAULT_PLUGIN_USER_AGENT);

        let dbg = format!("{creds:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("k-demo-1"));
    }

    #[test]
    fn rejects_header_injection_control_chars_and_oversized_slots() {
        let mut state = MemorySealedState::default();
        let injected = serde_json::to_vec(&json!({
            "api_key": "bad\r\nX-Injected: 1"
        }))
        .unwrap();
        state.put("pt.mteam.credentials", &injected, None).unwrap();
        assert!(matches!(
            SiteCredentials::load_for_site(&mut state, "mteam"),
            Err(CredentialLoadError::InvalidSlotValue { .. })
        ));

        let mut oversized = MemorySealedState::default();
        oversized
            .put(
                "pt.mteam.credentials",
                &vec![b' '; MAX_SLOT_JSON_BYTES + 1],
                None,
            )
            .unwrap();
        assert!(matches!(
            SiteCredentials::load_for_site(&mut oversized, "mteam"),
            Err(CredentialLoadError::InvalidSlotValue { .. })
        ));
    }
}

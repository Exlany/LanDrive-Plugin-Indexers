//! Wire contract definitions for `stdio-framed-jsonrpc-v1` under `media.subscription-backend@1`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Canonical core package plugin identifier declared in `plugins/pt-api-adapters/landrive.plugin.json`.
pub const PLUGIN_ID: &str = "org.exlany.pt-api-adapters";
/// Canonical extended package plugin identifier declared in `plugins/pt-api-adapters-ext/landrive.plugin.json`.
pub const PLUGIN_EXT_ID: &str = "org.exlany.pt-api-adapters-ext";
/// Canonical plugin version.
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns the active plugin package identifier reported by `LANDRIVE_PLUGIN_ID` (defaults to [`PLUGIN_ID`]).
pub fn active_plugin_id() -> &'static str {
    match std::env::var("LANDRIVE_PLUGIN_ID").ok().as_deref() {
        Some(PLUGIN_EXT_ID) => PLUGIN_EXT_ID,
        _ => PLUGIN_ID,
    }
}
/// Canonical stdio transport protocol identifier.
pub const WIRE_PROTOCOL: &str = "stdio-framed-jsonrpc-v1";
/// Capability contract ID for read-only PT tracker search and subscription queries.
pub const SUBSCRIPTION_BACKEND_CONTRACT: &str = "media.subscription-backend@1";
/// Maximum inbound host request frame size matching `landrive.plugin.json` `max_input_bytes` (128 KiB).
pub const MAX_HOST_INPUT_BYTES: usize = 131_072;
/// Maximum outbound response frame size matching `landrive.plugin.json` `max_output_bytes` (1 MiB).
pub const MAX_HOST_OUTPUT_BYTES: usize = 1_048_576;
/// Maximum `sealed_state` callback frame size matching `LanDrive` host ceiling (48 KiB).
pub const MAX_SEALED_STATE_FRAME_BYTES: usize = 48 * 1024;
/// Upper wire framing ceiling (2 MiB).
pub const MAX_WIRE_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Maximum deadline honored per invocation (30s).
pub const MAX_DEADLINE_MS: u64 = 30_000;
/// Fallback invocation ID used in error responses when the caller supplied an invalid ID.
pub const FALLBACK_INVOCATION_ID: &str = "invalid-invocation";

/// Validates an invocation identifier (`1..=64` non-blank bytes, zero control chars).
pub fn is_valid_invocation_id(raw: &str) -> bool {
    !raw.trim().is_empty() && raw.len() <= 64 && !raw.chars().any(char::is_control)
}

/// Validates a BCP-47-like locale string (`2..=35` ASCII tag bytes, zero control/whitespace chars).
pub fn is_valid_locale(raw: &str) -> bool {
    (2..=35).contains(&raw.len())
        && !raw.chars().any(|c| c.is_control() || c.is_whitespace())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Returns a schema-safe `contract_version` for error echoes.
pub fn canonical_error_contract(raw: &str) -> &str {
    match raw {
        SUBSCRIPTION_BACKEND_CONTRACT => raw,
        _ => SUBSCRIPTION_BACKEND_CONTRACT,
    }
}

/// Returns a schema-safe `invocation_id` for error echoes.
pub fn canonical_error_invocation_id(raw: &str) -> &str {
    if is_valid_invocation_id(raw) {
        raw
    } else {
        FALLBACK_INVOCATION_ID
    }
}

/// Non-secret ordinary plugin configuration matching `schemas/config.schema.json`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginOrdinaryConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled_site_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_interval_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer_freeleech: Option<bool>,
}

impl PluginOrdinaryConfig {
    /// Validates every supplied ordinary configuration field against `schemas/config.schema.json`.
    ///
    /// # Errors
    /// Returns a human-readable validation error string when any field is out of bounds.
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Some(ms) = self.min_interval_ms
            && !(500..=60_000).contains(&ms)
        {
            return Err("config.min_interval_ms must be 500..=60000");
        }
        if let Some(ids) = &self.enabled_site_ids {
            if ids.len() > 15 {
                return Err("config.enabled_site_ids exceeds 15 items");
            }
            for id in ids {
                if id.is_empty()
                    || id.len() > 64
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                {
                    return Err("config.enabled_site_ids contains invalid site_id");
                }
            }
        }
        Ok(())
    }
}

/// Closed inbound frame set received from the `LanDrive` host over stdin.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "frame_type", rename_all = "snake_case", deny_unknown_fields)]
pub enum InboundFrame {
    /// Capability invocation for `media.subscription-backend@1`.
    PluginRequest { request: PluginRequest },
    /// Lightweight standalone health probe frame.
    HealthCheck { invocation_id: String },
    /// Reply from the host for a `sealed_state` callback initiated by the plugin.
    SealedStateResponse { call_id: u32, outcome: Value },
}

/// Closed outbound frame set written by the plugin to stdout.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "frame_type", rename_all = "snake_case", deny_unknown_fields)]
pub enum OutboundFrame {
    /// Bidirectional callback asking the host to read/write/delete one encrypted state slot.
    SealedStateRequest { call_id: u32, request: Value },
    /// Final read-only capability response.
    PluginResponse { response: PluginResponse },
    /// Final standalone health probe response.
    HealthCheckResponse {
        invocation_id: String,
        report: HealthReport,
    },
}

/// Closed read-only operations exposed by this plugin.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginOperation {
    /// Diagnostic readiness check across registered adapters.
    HealthCheck,
    /// Lists all 15 supported L2/L3 site adapters and their protocol families.
    ListAdapters,
    /// Executes a normalized torrent search against one allowlisted site adapter.
    Search,
}

impl PluginOperation {
    /// Returns whether `self` is permitted under `contract_version`.
    pub fn is_allowed_for_contract(self, contract_version: &str) -> bool {
        contract_version == SUBSCRIPTION_BACKEND_CONTRACT
    }
}

/// Validated capability invocation envelope.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginRequest {
    pub contract_version: String,
    pub invocation_id: String,
    pub operation: PluginOperation,
    pub locale: String,
    pub deadline_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<PluginOrdinaryConfig>,
    pub payload: Value,
}

/// Top-level response outcome status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginResponseStatus {
    Ok,
    Error,
}

/// Closed error taxonomy matching `landrive.plugin.json` `provides[*].error_codes`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginErrorCode {
    InvalidInput,
    NotConfigured,
    AuthFailed,
    NotFound,
    RateLimited,
    UpstreamUnavailable,
    InvalidResponse,
    Timeout,
    Cancelled,
}

/// Structured error object returned inside [`PluginResponse`].
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginError {
    pub code: PluginErrorCode,
    pub message: String,
}

/// Structured diagnostics attached to every capability response.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginDiagnostics {
    pub from_cache: bool,
    pub rate_limited: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

/// Capability response envelope.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginResponse {
    pub contract_version: String,
    pub invocation_id: String,
    pub status: PluginResponseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PluginError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    pub diagnostics: PluginDiagnostics,
}

impl PluginResponse {
    /// Constructs a successful response carrying a JSON object payload.
    pub fn ok(
        contract_version: impl Into<String>,
        invocation_id: impl Into<String>,
        data: Value,
        from_cache: bool,
    ) -> Self {
        Self {
            contract_version: contract_version.into(),
            invocation_id: invocation_id.into(),
            status: PluginResponseStatus::Ok,
            error: None,
            data: Some(data),
            diagnostics: PluginDiagnostics {
                from_cache,
                rate_limited: false,
                retry_after_secs: None,
            },
        }
    }

    /// Constructs a schema-safe bounded error response (`<= 240` chars, zero control chars).
    pub fn err(
        contract_version: &str,
        invocation_id: &str,
        code: PluginErrorCode,
        message: impl Into<String>,
        retry_after_secs: Option<u64>,
    ) -> Self {
        let cleaned: String = message
            .into()
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let mut msg = cleaned.trim().to_owned();
        if msg.is_empty() {
            "plugin invocation failed".clone_into(&mut msg);
        }
        if msg.chars().count() > 240 {
            msg = msg.chars().take(240).collect();
        }
        let bounded_retry = retry_after_secs.map(|s| s.clamp(1, 3600));
        Self {
            contract_version: canonical_error_contract(contract_version).to_owned(),
            invocation_id: canonical_error_invocation_id(invocation_id).to_owned(),
            status: PluginResponseStatus::Error,
            error: Some(PluginError { code, message: msg }),
            data: None,
            diagnostics: PluginDiagnostics {
                from_cache: false,
                rate_limited: code == PluginErrorCode::RateLimited,
                retry_after_secs: bounded_retry,
            },
        }
    }
}

/// Closed readiness state reported by health checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Ready,
    NotConfigured,
    RateLimited,
    Degraded,
}

/// Presence-only per-site adapter readiness summary (never exposes secret values).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SiteAdapterSummary {
    pub site_id: String,
    pub display_name: String,
    pub protocol_family: String,
    pub primary_host: String,
    pub credential_slot: String,
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_remaining_secs: Option<u64>,
}

/// Structured plugin health check report (safe to expose to diagnostics; zero secrets).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthReport {
    pub status: HealthStatus,
    pub plugin_id: String,
    pub plugin_version: String,
    pub protocol: String,
    pub capabilities: Vec<String>,
    pub supported_site_count: usize,
    pub configured_site_count: usize,
    pub supported_sites: Vec<SiteAdapterSummary>,
    pub egress_proxy_mode: String,
    pub pacing_min_interval_ms: u64,
}

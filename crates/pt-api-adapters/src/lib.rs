//! Clean-room pure Rust `managed-native-process` plugin providing L2/L3 specialized PT API
//! adapters for `LanDrive` (`media.subscription-backend@1`, `stdio-framed-jsonrpc-v1`).

pub mod credentials;
pub mod model;
pub mod pacing;
pub mod protocols;
pub mod registry;
pub mod rpc;
pub mod sealed_state;
pub mod transport;

use crate::credentials::SiteCredentials;
use crate::model::{AdapterError, SearchQuery};
use crate::pacing::{DEFAULT_MIN_INTERVAL_MS, SiteRateLimiterRegistry};
use crate::protocols::{AdapterContext, dispatch_search};
use crate::registry::{SiteRegistry, active_site_registry};
use crate::rpc::contract::{
    HealthReport, HealthStatus, InboundFrame, MAX_DEADLINE_MS, MAX_HOST_INPUT_BYTES,
    MAX_HOST_OUTPUT_BYTES, OutboundFrame, PLUGIN_VERSION, PluginErrorCode, PluginOperation,
    PluginOrdinaryConfig, PluginRequest, PluginResponse, SUBSCRIPTION_BACKEND_CONTRACT,
    SiteAdapterSummary, WIRE_PROTOCOL, active_plugin_id, is_valid_invocation_id, is_valid_locale,
};
use crate::rpc::{read_frame_with_limit, write_frame_with_limit};
use crate::sealed_state::{SealedStateBackend, StdioSealedState};
use crate::transport::{HttpTransport, detect_egress_proxy_mode};
use serde_json::json;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Runtime configuration derived from ordinary non-secret plugin settings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdapterServiceConfig {
    pub enabled_site_ids: Option<Vec<String>>,
    pub min_interval_ms: u64,
    pub prefer_freeleech: bool,
}

impl Default for AdapterServiceConfig {
    fn default() -> Self {
        Self {
            enabled_site_ids: None,
            min_interval_ms: DEFAULT_MIN_INTERVAL_MS,
            prefer_freeleech: false,
        }
    }
}

impl AdapterServiceConfig {
    /// Applies validated ordinary configuration from a host [`PluginRequest`].
    #[must_use]
    pub fn with_ordinary_config(mut self, cfg: &PluginOrdinaryConfig) -> Self {
        if let Some(ids) = &cfg.enabled_site_ids {
            self.enabled_site_ids = Some(ids.clone());
        }
        if let Some(ms) = cfg.min_interval_ms {
            self.min_interval_ms = ms;
        }
        if let Some(pref) = cfg.prefer_freeleech {
            self.prefer_freeleech = pref;
        }
        self
    }

    /// Returns whether `site_id` is enabled under the active ordinary config.
    ///
    /// `None` enables all registered adapters by default; `Some(empty)` disables all adapters.
    pub fn is_site_enabled(&self, site_id: &str) -> bool {
        match &self.enabled_site_ids {
            None => true,
            Some(list) => list.iter().any(|s| s.eq_ignore_ascii_case(site_id)),
        }
    }
}

/// Core stateless-per-invocation adapter service holding the HTTPS transport, rate limiter,
/// and validated declarative [`SiteRegistry`].
#[derive(Debug)]
pub struct PtAdapterService {
    transport: Arc<dyn HttpTransport>,
    rate_limiter: Arc<SiteRateLimiterRegistry>,
    config: AdapterServiceConfig,
    registry: Arc<SiteRegistry>,
}

impl PtAdapterService {
    /// Creates a new service with a fresh per-site rate-limiter registry and the active [`SiteRegistry`].
    pub fn new(transport: Arc<dyn HttpTransport>, config: AdapterServiceConfig) -> Self {
        Self::with_registry(
            transport,
            Arc::new(SiteRateLimiterRegistry::default()),
            config,
            Arc::new(active_site_registry().clone()),
        )
    }

    /// Creates a new service sharing an existing [`SiteRateLimiterRegistry`] and the active [`SiteRegistry`].
    pub fn with_rate_limiter(
        transport: Arc<dyn HttpTransport>,
        rate_limiter: Arc<SiteRateLimiterRegistry>,
        config: AdapterServiceConfig,
    ) -> Self {
        Self::with_registry(
            transport,
            rate_limiter,
            config,
            Arc::new(active_site_registry().clone()),
        )
    }

    /// Creates a new service with an explicit validated [`SiteRegistry`] (e.g. runtime override or tests).
    pub fn with_registry(
        transport: Arc<dyn HttpTransport>,
        rate_limiter: Arc<SiteRateLimiterRegistry>,
        config: AdapterServiceConfig,
        registry: Arc<SiteRegistry>,
    ) -> Self {
        Self {
            transport,
            rate_limiter,
            config,
            registry,
        }
    }

    /// Returns a reference to the active ordinary configuration.
    pub const fn config(&self) -> &AdapterServiceConfig {
        &self.config
    }

    /// Returns a reference to the per-site rate-limiter registry.
    pub fn rate_limiter(&self) -> &SiteRateLimiterRegistry {
        &self.rate_limiter
    }

    /// Returns a reference to the active declarative [`SiteRegistry`].
    pub fn registry(&self) -> &SiteRegistry {
        &self.registry
    }

    /// Executes a normalized search against one registered L2/L3 site adapter.
    ///
    /// # Errors
    /// Returns [`AdapterError`] on validation, credential, rate-limit, auth, or parse failure.
    pub fn search<S: SealedStateBackend + ?Sized>(
        &self,
        mut query: SearchQuery,
        deadline: Instant,
        state: &mut S,
    ) -> Result<crate::model::SearchResponseData, AdapterError> {
        query.validate()?;
        let spec = self
            .registry
            .find_site(&query.site_id)
            .ok_or_else(|| AdapterError::NotFound(query.site_id.clone()))?;
        if !self.config.is_site_enabled(&spec.site_id) {
            return Err(AdapterError::NotConfigured(format!(
                "site '{}' is disabled in plugin configuration",
                spec.site_id
            )));
        }

        let creds = SiteCredentials::load_for_slot(state, &spec.auth.slot)
            .map_err(|_| AdapterError::InvalidInput("invalid credential slot".to_owned()))?;
        if !creds.has_any_credential() {
            return Err(AdapterError::NotConfigured(spec.site_id.clone()));
        }

        let effective_interval_ms = self
            .config
            .min_interval_ms
            .max(spec.rate_limit.min_interval_ms);
        let ctx = AdapterContext {
            spec,
            transport: self.transport.as_ref(),
            rate_limiter: self.rate_limiter.as_ref(),
            creds: &creds,
            min_interval: Duration::from_millis(effective_interval_ms),
            deadline,
        };
        dispatch_search(&ctx, &query, self.config.prefer_freeleech)
    }
}

/// Builds a presence-only [`HealthReport`] covering all registered specialized adapters (zero secrets).
pub fn build_health_report<S: SealedStateBackend + ?Sized>(
    service: &PtAdapterService,
    state: &mut S,
) -> HealthReport {
    let sites = service.registry().sites();
    let mut supported_sites = Vec::with_capacity(sites.len());
    let mut configured_count = 0usize;
    let mut any_rate_limited = false;
    let mut any_slot_error = false;

    for spec in sites {
        let configured =
            if let Ok(present) = SiteCredentials::has_slot_credential(state, &spec.auth.slot) {
                present
            } else {
                any_slot_error = true;
                false
            };
        if configured {
            configured_count += 1;
        }
        let cooldown = service
            .rate_limiter()
            .cooldown_remaining_secs(&spec.site_id);
        if cooldown.is_some() {
            any_rate_limited = true;
        }
        supported_sites.push(SiteAdapterSummary {
            site_id: spec.site_id.clone(),
            display_name: spec.display_name.clone(),
            protocol_family: spec.protocol_family.as_str().to_owned(),
            primary_host: spec.api_host.clone(),
            credential_slot: spec.auth.slot.clone(),
            configured,
            cooldown_remaining_secs: cooldown,
        });
    }

    let status = if any_slot_error {
        HealthStatus::Degraded
    } else if configured_count == 0 {
        HealthStatus::NotConfigured
    } else if any_rate_limited {
        HealthStatus::RateLimited
    } else {
        HealthStatus::Ready
    };

    HealthReport {
        status,
        plugin_id: active_plugin_id().to_owned(),
        plugin_version: PLUGIN_VERSION.to_owned(),
        protocol: WIRE_PROTOCOL.to_owned(),
        capabilities: vec![SUBSCRIPTION_BACKEND_CONTRACT.to_owned()],
        supported_site_count: supported_sites.len(),
        configured_site_count: configured_count,
        supported_sites,
        egress_proxy_mode: detect_egress_proxy_mode().to_owned(),
        pacing_min_interval_ms: service.config().min_interval_ms,
    }
}

/// Validates and dispatches one [`PluginRequest`] into a schema-safe [`PluginResponse`].
pub fn handle_plugin_request<S: SealedStateBackend + ?Sized>(
    req: &PluginRequest,
    service: &PtAdapterService,
    state: &mut S,
) -> PluginResponse {
    if let Some(err_resp) = validate_plugin_request(req, service.registry()) {
        return err_resp;
    }

    match req.operation {
        PluginOperation::HealthCheck => {
            let report = build_health_report(service, state);
            match serde_json::to_value(report) {
                Ok(val) => {
                    PluginResponse::ok(&req.contract_version, &req.invocation_id, val, false)
                }
                Err(err) => PluginResponse::err(
                    &req.contract_version,
                    &req.invocation_id,
                    PluginErrorCode::InvalidResponse,
                    err.to_string(),
                    None,
                ),
            }
        }
        PluginOperation::ListAdapters => {
            let adapters: Vec<_> = service
                .registry()
                .sites()
                .iter()
                .map(|spec| {
                    json!({
                        "site_id": spec.site_id,
                        "display_name": spec.display_name,
                        "protocol_family": spec.protocol_family.as_str(),
                        "api_host": spec.api_host,
                        "web_host": spec.web_host,
                        "allowed_hosts": spec.allowed_hosts,
                        "credential_slot": spec.auth.slot,
                        "min_interval_ms": spec.rate_limit.min_interval_ms,
                    })
                })
                .collect();
            PluginResponse::ok(
                &req.contract_version,
                &req.invocation_id,
                json!({
                    "count": adapters.len(),
                    "adapters": adapters,
                }),
                false,
            )
        }
        PluginOperation::Search => dispatch_search_request(req, service, state),
    }
}

fn validate_plugin_request(req: &PluginRequest, registry: &SiteRegistry) -> Option<PluginResponse> {
    if !is_valid_invocation_id(&req.invocation_id) {
        return Some(PluginResponse::err(
            &req.contract_version,
            &req.invocation_id,
            PluginErrorCode::InvalidInput,
            "invocation_id must be 1..=64 non-control characters",
            None,
        ));
    }
    if !req.operation.is_allowed_for_contract(&req.contract_version) {
        return Some(PluginResponse::err(
            &req.contract_version,
            &req.invocation_id,
            PluginErrorCode::InvalidInput,
            "unsupported contract or operation",
            None,
        ));
    }
    if !is_valid_locale(&req.locale) {
        return Some(PluginResponse::err(
            &req.contract_version,
            &req.invocation_id,
            PluginErrorCode::InvalidInput,
            "locale must be a valid BCP-47 tag",
            None,
        ));
    }
    if req.deadline_ms == 0 || req.deadline_ms > MAX_DEADLINE_MS {
        return Some(PluginResponse::err(
            &req.contract_version,
            &req.invocation_id,
            PluginErrorCode::InvalidInput,
            format!("deadline_ms must be within 1..={MAX_DEADLINE_MS}"),
            None,
        ));
    }
    if let Some(cfg) = &req.config
        && let Err(msg) = cfg.validate().and_then(|()| {
            if let Some(ids) = &cfg.enabled_site_ids
                && (ids.len() > registry.sites().len()
                    || ids.iter().any(|id| registry.find_site(id).is_none()))
            {
                return Err("config.enabled_site_ids exceeds the active catalog");
            }
            Ok(())
        })
    {
        return Some(PluginResponse::err(
            &req.contract_version,
            &req.invocation_id,
            PluginErrorCode::InvalidInput,
            msg,
            None,
        ));
    }
    None
}

fn dispatch_search_request<S: SealedStateBackend + ?Sized>(
    req: &PluginRequest,
    service: &PtAdapterService,
    state: &mut S,
) -> PluginResponse {
    let query: SearchQuery = match serde_json::from_value(req.payload.clone()) {
        Ok(q) => q,
        Err(_) => {
            return PluginResponse::err(
                &req.contract_version,
                &req.invocation_id,
                PluginErrorCode::InvalidInput,
                "invalid search payload",
                None,
            );
        }
    };
    let deadline = Instant::now() + Duration::from_millis(req.deadline_ms);
    match service.search(query, deadline, state) {
        Ok(data) => match serde_json::to_value(data) {
            Ok(val) => PluginResponse::ok(&req.contract_version, &req.invocation_id, val, false),
            Err(err) => PluginResponse::err(
                &req.contract_version,
                &req.invocation_id,
                PluginErrorCode::InvalidResponse,
                err.to_string(),
                None,
            ),
        },
        Err(err) => PluginResponse::err(
            &req.contract_version,
            &req.invocation_id,
            err.to_error_code(),
            err.to_string(),
            err.retry_after_secs(),
        ),
    }
}

/// Processes a single `stdio-framed-jsonrpc-v1` invocation over arbitrary `Read`/`Write` streams.
///
/// # Errors
/// Returns I/O or JSON framing errors when the wire protocol is violated.
pub fn handle_stdio_exchange<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    transport: Arc<dyn HttpTransport>,
    rate_limiter: Arc<SiteRateLimiterRegistry>,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw_in = read_frame_with_limit(reader, MAX_HOST_INPUT_BYTES)?;
    let frame: InboundFrame = serde_json::from_slice(&raw_in)?;
    let out_frame = {
        let mut sealed_state = StdioSealedState::new(reader, writer);
        match frame {
            InboundFrame::PluginRequest { request } => {
                let cfg = request
                    .config
                    .as_ref()
                    .map_or_else(AdapterServiceConfig::default, |c| {
                        AdapterServiceConfig::default().with_ordinary_config(c)
                    });
                let service = PtAdapterService::with_rate_limiter(transport, rate_limiter, cfg);
                let response = handle_plugin_request(&request, &service, &mut sealed_state);
                OutboundFrame::PluginResponse { response }
            }
            InboundFrame::HealthCheck { invocation_id } => {
                if !is_valid_invocation_id(&invocation_id) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "health_check invocation_id must be 1..=64 non-control bytes",
                    )
                    .into());
                }
                let service = PtAdapterService::with_rate_limiter(
                    transport,
                    rate_limiter,
                    AdapterServiceConfig::default(),
                );
                let report = build_health_report(&service, &mut sealed_state);
                OutboundFrame::HealthCheckResponse {
                    invocation_id,
                    report,
                }
            }
            InboundFrame::SealedStateResponse { .. } => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected sealed_state_response as initial frame",
                )
                .into());
            }
        }
    };

    let encoded = serde_json::to_vec(&out_frame)?;
    write_frame_with_limit(writer, &encoded, MAX_HOST_OUTPUT_BYTES)?;
    Ok(())
}

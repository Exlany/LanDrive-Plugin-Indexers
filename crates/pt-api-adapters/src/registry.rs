//! Declarative site registry loader and validator for the 15 specialized L2/L3 PT adapters.
//!
//! By default, the validated catalog is compiled in from
//! `plugins/pt-api-adapters/sites.v1.json`. An optional runtime override path may be provided
//! via [`ENV_SITES_CONFIG_PATH`] (`LANDRIVE_PT_SITES_PATH`) and is validated fail-closed with
//! the same schema, public-domain, and host-cap invariants.

use crate::model::{
    AuthConfig, AuthMode, AuthRequirement, CategoryMap, EndpointsConfig, ProtocolFamily,
    RateLimitConfig, SiteSpec,
};
use crate::rpc::contract::{PLUGIN_EXT_ID, PLUGIN_ID};
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Expected `schema_version` in `sites.v1.json`.
pub const SITES_SCHEMA_VERSION: u32 = 1;
/// Expected `catalog_kind` discriminator in `sites.v1.json`.
pub const SITES_CATALOG_KIND: &str = "pt-api-adapters-sites@1";
/// Maximum primary egress allowlist entries permitted per native plugin package by `LanDrive`.
pub const MAX_PACKAGE_EGRESS_HOSTS: usize = 8;
/// Maximum byte length accepted for a runtime `sites.v1.json` override file (256 KiB).
pub const MAX_SITES_CONFIG_BYTES: usize = 256 * 1024;
/// Optional environment variable specifying a runtime override path for `sites.v1.json`.
pub const ENV_SITES_CONFIG_PATH: &str = "LANDRIVE_PT_SITES_PATH";
/// Compile-time bundled declarative catalog (`plugins/pt-api-adapters/sites.v1.json`).
pub const BUNDLED_SITES_V1_JSON: &str =
    include_str!("../../../plugins/pt-api-adapters/sites.v1.json");

const FORBIDDEN_TLDS: &[&str] = &[
    "localhost",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "corp",
    "private",
    "arpa",
    "lan",
    "home",
    "onion",
    "i2p",
    "alt",
    "test",
    "invalid",
];

pub(crate) const TRANSPORT_HEADERS: &[&str] = &[
    "accept-encoding",
    "connection",
    "content-length",
    "expect",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

const FORBIDDEN_STATIC_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "x-api-key",
    "x-csrf-token",
    "x-milkie-auth",
];

const FORBIDDEN_PARAM_NAMES: &[&str] = &[
    "apikey",
    "api_key",
    "authkey",
    "authorization",
    "cookie",
    "cookies",
    "passkey",
    "password",
    "rsskey",
    "secret",
    "sig",
    "sign",
    "token",
    "torrent_pass",
];

/// Errors produced when loading or validating declarative `sites.v1.json` catalogs or manifests.
#[derive(Debug, thiserror::Error)]
pub enum SiteRegistryError {
    #[error("failed reading sites catalog: {0}")]
    Io(#[from] std::io::Error),
    #[error("sites catalog exceeds maximum size ({max_bytes} bytes)")]
    FileTooLarge { max_bytes: usize },
    #[error("invalid sites catalog JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("sites catalog validation failed: {0}")]
    Validation(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSitesCatalog {
    schema_version: u32,
    catalog_kind: String,
    sites: Vec<RawSiteEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSiteEntry {
    site_id: String,
    display_name: String,
    package_id: String,
    protocol_family: ProtocolFamily,
    api_base_url: String,
    web_base_url: String,
    alternate_domains: Vec<String>,
    endpoints: EndpointsConfig,
    auth: AuthConfig,
    headers: BTreeMap<String, String>,
    category_map: CategoryMap,
    sort_map: BTreeMap<String, String>,
    rate_limit: RateLimitConfig,
}

/// Validated declarative registry of specialized PT site adapters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteRegistry {
    schema_version: u32,
    catalog_kind: String,
    sites: Vec<SiteSpec>,
}

static BUNDLED_REGISTRY: OnceLock<SiteRegistry> = OnceLock::new();
static ACTIVE_REGISTRY: OnceLock<SiteRegistry> = OnceLock::new();

impl SiteRegistry {
    /// Returns the validated compile-time bundled site registry (`plugins/pt-api-adapters/sites.v1.json`).
    ///
    /// # Panics
    /// Panics only if the compile-time bundled `sites.v1.json` is malformed (prevented by CI tests).
    pub fn bundled() -> &'static Self {
        BUNDLED_REGISTRY.get_or_init(|| {
            Self::from_json_str(BUNDLED_SITES_V1_JSON)
                .expect("bundled plugins/pt-api-adapters/sites.v1.json must be valid")
        })
    }

    /// Parses and strictly validates a declarative `sites.v1.json` document.
    ///
    /// # Errors
    /// Returns [`SiteRegistryError`] on JSON syntax errors, schema mismatches, non-public hosts,
    /// unsafe paths/headers, credential leakage, or package egress host cap violations.
    pub fn from_json_str(raw: &str) -> Result<Self, SiteRegistryError> {
        if raw.len() > MAX_SITES_CONFIG_BYTES {
            return Err(SiteRegistryError::FileTooLarge {
                max_bytes: MAX_SITES_CONFIG_BYTES,
            });
        }
        let parsed: RawSitesCatalog = serde_json::from_str(raw)?;
        if parsed.schema_version != SITES_SCHEMA_VERSION {
            return Err(SiteRegistryError::Validation(format!(
                "unsupported schema_version {} (expected {SITES_SCHEMA_VERSION})",
                parsed.schema_version
            )));
        }
        if parsed.catalog_kind != SITES_CATALOG_KIND {
            return Err(SiteRegistryError::Validation(format!(
                "unsupported catalog_kind '{}' (expected '{SITES_CATALOG_KIND}')",
                parsed.catalog_kind
            )));
        }
        if parsed.sites.is_empty() || parsed.sites.len() > 64 {
            return Err(SiteRegistryError::Validation(format!(
                "sites count {} must be within 1..=64",
                parsed.sites.len()
            )));
        }

        let mut seen_ids = BTreeSet::new();
        let mut prev_id: Option<String> = None;
        let mut package_hosts: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut sites = Vec::with_capacity(parsed.sites.len());

        for entry in parsed.sites {
            let spec = validate_site_entry(entry)?;
            if !seen_ids.insert(spec.site_id.clone()) {
                return Err(SiteRegistryError::Validation(format!(
                    "duplicate site_id '{}'",
                    spec.site_id
                )));
            }
            if let Some(prev) = &prev_id
                && prev.as_str() >= spec.site_id.as_str()
            {
                return Err(SiteRegistryError::Validation(format!(
                    "sites must be strictly sorted by site_id near '{}'",
                    spec.site_id
                )));
            }
            prev_id = Some(spec.site_id.clone());
            package_hosts
                .entry(spec.package_id.clone())
                .or_default()
                .insert(spec.api_host.clone());
            sites.push(spec);
        }

        for (pkg, hosts) in &package_hosts {
            if hosts.len() > MAX_PACKAGE_EGRESS_HOSTS {
                return Err(SiteRegistryError::Validation(format!(
                    "package '{pkg}' has {} primary egress hosts, exceeding host cap {MAX_PACKAGE_EGRESS_HOSTS}",
                    hosts.len()
                )));
            }
        }

        Ok(Self {
            schema_version: parsed.schema_version,
            catalog_kind: parsed.catalog_kind,
            sites,
        })
    }

    /// Parses and validates a runtime override `sites.v1.json` document against both schema rules
    /// and the compile-time static manifest egress baseline ([`SiteRegistry::bundled`]).
    ///
    /// Runtime overrides can tune endpoints, headers, category/sort maps, or pacing, but CANNOT
    /// add undeclared sites, reassign packages, redirect a site's `api_base_url` to another host,
    /// or introduce any domain outside the static manifest `egress_allowlist` baseline.
    ///
    /// # Errors
    /// Returns [`SiteRegistryError`] on any schema, security, or static egress baseline violation.
    pub fn from_override_json_str(raw: &str) -> Result<Self, SiteRegistryError> {
        let candidate = Self::from_json_str(raw)?;
        candidate.validate_against_static_baseline(Self::bundled())?;
        Ok(candidate)
    }

    /// Enforces fail-closed parity between a runtime override registry and the immutable
    /// compile-time static baseline so runtime overrides can never expand outbound egress or
    /// redirect one site's credentials to another site's domain.
    ///
    /// # Errors
    /// Returns [`SiteRegistryError::Validation`] if any site is unknown, changes `package_id`,
    /// substitutes an unapproved `api_host`, or introduces any host outside the baseline site's
    /// declared allowed hosts.
    pub fn validate_against_static_baseline(
        &self,
        baseline: &Self,
    ) -> Result<(), SiteRegistryError> {
        for site in &self.sites {
            let base_site = baseline.find_site(&site.site_id).ok_or_else(|| {
                SiteRegistryError::Validation(format!(
                    "runtime override site '{}' is not declared in static manifest baseline",
                    site.site_id
                ))
            })?;
            if site.package_id != base_site.package_id {
                return Err(SiteRegistryError::Validation(format!(
                    "runtime override site '{}' cannot change package_id from '{}' to '{}'",
                    site.site_id, base_site.package_id, site.package_id
                )));
            }
            if !site.api_host.eq_ignore_ascii_case(&base_site.api_host) {
                return Err(SiteRegistryError::Validation(format!(
                    "runtime override site '{}' api_base_url host '{}' is not permitted by static manifest egress_allowlist (expected '{}')",
                    site.site_id, site.api_host, base_site.api_host
                )));
            }
            for host in &site.allowed_hosts {
                if !base_site
                    .allowed_hosts
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(host))
                {
                    return Err(SiteRegistryError::Validation(format!(
                        "runtime override site '{}' host '{}' is not permitted by static baseline allowed hosts",
                        site.site_id, host
                    )));
                }
            }
        }
        Ok(())
    }

    /// Loads and validates a runtime override `sites.v1.json` catalog from disk.
    ///
    /// Rejects symlinks and non-regular files (FIFOs, devices, directories), verifies regular-file
    /// metadata on the opened file handle to eliminate TOCTOU races, reads strictly bounded to
    /// `MAX_SITES_CONFIG_BYTES + 1` bytes before UTF-8/JSON parsing, and enforces the static
    /// manifest `egress_allowlist` baseline.
    ///
    /// # Errors
    /// Returns [`SiteRegistryError`] if the path is a symlink or special file, cannot be read,
    /// exceeds size bounds, is not valid UTF-8, or fails schema/baseline validation.
    pub fn from_path(path: &Path) -> Result<Self, SiteRegistryError> {
        let link_meta = std::fs::symlink_metadata(path)?;
        if link_meta.file_type().is_symlink() {
            return Err(SiteRegistryError::Validation(
                "sites catalog path must not be a symlink".to_owned(),
            ));
        }
        if !link_meta.file_type().is_file() {
            return Err(SiteRegistryError::Validation(
                "sites catalog path must be a regular file".to_owned(),
            ));
        }
        let file = std::fs::File::open(path)?;
        let file_meta = file.metadata()?;
        if !file_meta.file_type().is_file() {
            return Err(SiteRegistryError::Validation(
                "sites catalog handle must refer to a regular file".to_owned(),
            ));
        }
        let raw = read_bounded_utf8(file, MAX_SITES_CONFIG_BYTES)?;
        Self::from_override_json_str(&raw)
    }

    /// Loads the runtime override from [`ENV_SITES_CONFIG_PATH`] when set and non-empty,
    /// or uses the bundled catalog. A host-supplied package ID limits discovery,
    /// credential reads and searches to that package.
    ///
    /// # Errors
    /// Fails closed when [`ENV_SITES_CONFIG_PATH`] is non-UTF-8, contains control characters,
    /// points to a symlink/special/oversized file, or violates static egress baseline rules.
    pub fn load_default_or_env() -> Result<Self, SiteRegistryError> {
        let mut registry = match parse_env_sites_path(std::env::var_os(ENV_SITES_CONFIG_PATH))? {
            Some(path) => Self::from_path(&path)?,
            None => Self::bundled().clone(),
        };
        if let Some(package) = std::env::var_os("LANDRIVE_PLUGIN_ID") {
            registry
                .sites
                .retain(|site| Some(site.package_id.as_str()) == package.to_str());
            if registry.sites.is_empty() {
                return Err(SiteRegistryError::Validation(
                    "no adapters for the selected package".to_owned(),
                ));
            }
        }
        Ok(registry)
    }

    /// Returns the validated `schema_version` (`1`).
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Returns the validated `catalog_kind` (`pt-api-adapters-sites@1`).
    pub fn catalog_kind(&self) -> &str {
        &self.catalog_kind
    }

    /// Returns all registered declarative site specifications.
    pub fn sites(&self) -> &[SiteSpec] {
        &self.sites
    }

    /// Looks up a registered specialized site specification by `site_id` (case-insensitive).
    pub fn find_site(&self, site_id: &str) -> Option<&SiteSpec> {
        let needle = site_id.trim().to_ascii_lowercase();
        self.sites.iter().find(|spec| spec.site_id == needle)
    }

    /// Returns `true` strictly when `host` appears in this registry's manifest-declared primary
    /// outbound HTTPS egress allowlist (`api_host` entries).
    pub fn is_allowed_egress_host(&self, host: &str) -> bool {
        if !is_valid_host_lookup_token(host) {
            return false;
        }
        self.sites
            .iter()
            .any(|spec| spec.api_host.eq_ignore_ascii_case(host))
    }

    /// Returns `true` strictly when `host` equals the primary outbound HTTPS egress host
    /// (`api_host`) declared for `site_id`.
    pub fn is_allowed_site_egress_host(&self, site_id: &str, host: &str) -> bool {
        if !is_valid_host_lookup_token(host) {
            return false;
        }
        self.find_site(site_id)
            .is_some_and(|spec| spec.api_host.eq_ignore_ascii_case(host))
    }

    /// Collects the deduplicated sorted list of primary outbound HTTPS `api_host`s for `package_id`.
    pub fn package_egress_hosts(&self, package_id: &str) -> Vec<&str> {
        let mut hosts: Vec<&str> = self
            .sites
            .iter()
            .filter(|spec| spec.package_id == package_id)
            .map(|spec| spec.api_host.as_str())
            .collect();
        hosts.sort_unstable();
        hosts.dedup();
        hosts
    }

    /// Collects the deduplicated sorted list of `site_id`s belonging to `package_id`.
    pub fn package_site_ids(&self, package_id: &str) -> Vec<&str> {
        let mut ids: Vec<&str> = self
            .sites
            .iter()
            .filter(|spec| spec.package_id == package_id)
            .map(|spec| spec.site_id.as_str())
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Collects the deduplicated sorted list of every manifest-declared outbound HTTPS egress host.
    pub fn all_allowed_egress_hosts(&self) -> Vec<&str> {
        let mut hosts: Vec<&str> = self
            .sites
            .iter()
            .map(|spec| spec.api_host.as_str())
            .collect();
        hosts.sort_unstable();
        hosts.dedup();
        hosts
    }

    /// Verifies that a `landrive.plugin.json` manifest strictly matches this registry's
    /// derived `egress_allowlist`, obeys `manifest_version = 1`, and respects host caps.
    ///
    /// # Errors
    /// Returns [`SiteRegistryError`] on JSON errors or any manifest/allowlist drift.
    pub fn verify_manifest_egress_allowlist(
        &self,
        package_id: &str,
        manifest_json: &str,
    ) -> Result<(), SiteRegistryError> {
        let doc: Value = serde_json::from_str(manifest_json)?;
        if doc.get("manifest_version").and_then(Value::as_u64) != Some(1) {
            return Err(SiteRegistryError::Validation(format!(
                "manifest for '{package_id}' must declare manifest_version = 1"
            )));
        }
        if doc.get("plugin_id").and_then(Value::as_str) != Some(package_id) {
            return Err(SiteRegistryError::Validation(format!(
                "manifest plugin_id mismatch (expected '{package_id}')"
            )));
        }
        let entries = doc
            .get("egress_allowlist")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                SiteRegistryError::Validation(format!(
                    "manifest for '{package_id}' missing egress_allowlist array"
                ))
            })?;
        if entries.is_empty() || entries.len() > MAX_PACKAGE_EGRESS_HOSTS {
            return Err(SiteRegistryError::Validation(format!(
                "manifest for '{package_id}' egress_allowlist length {} out of bounds 1..={MAX_PACKAGE_EGRESS_HOSTS}",
                entries.len()
            )));
        }

        let mut manifest_domains = Vec::with_capacity(entries.len());
        for entry in entries {
            let domain = entry.get("domain").and_then(Value::as_str).ok_or_else(|| {
                SiteRegistryError::Validation(format!(
                    "manifest for '{package_id}' egress_allowlist entry missing domain"
                ))
            })?;
            if entry.get("port").and_then(Value::as_u64) != Some(443) {
                return Err(SiteRegistryError::Validation(format!(
                    "manifest for '{package_id}' egress domain '{domain}' must use port 443"
                )));
            }
            if entry.get("purpose").and_then(Value::as_str) != Some("search_and_fetch") {
                return Err(SiteRegistryError::Validation(format!(
                    "manifest for '{package_id}' egress domain '{domain}' must use purpose 'search_and_fetch'"
                )));
            }
            manifest_domains.push(domain.to_owned());
        }
        let mut sorted_manifest = manifest_domains.clone();
        sorted_manifest.sort();
        sorted_manifest.dedup();
        if sorted_manifest.len() != manifest_domains.len() {
            return Err(SiteRegistryError::Validation(format!(
                "manifest for '{package_id}' contains duplicate egress_allowlist domains"
            )));
        }
        if manifest_domains != sorted_manifest {
            return Err(SiteRegistryError::Validation(format!(
                "manifest for '{package_id}' egress_allowlist domains must be canonically sorted"
            )));
        }

        let expected: Vec<String> = self
            .package_egress_hosts(package_id)
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        if manifest_domains != expected {
            return Err(SiteRegistryError::Validation(format!(
                "manifest egress_allowlist drift for '{package_id}': manifest={manifest_domains:?}, expected={expected:?}"
            )));
        }
        Ok(())
    }
}

/// Initializes the process-wide active [`SiteRegistry`] (called once at process startup)
/// after verifying the registry strictly obeys the static manifest egress baseline.
/// Subsequent calls are ignored if already initialized.
///
/// # Errors
/// Returns [`SiteRegistryError::Validation`] if `registry` violates the static egress baseline.
pub fn init_active_site_registry(registry: SiteRegistry) -> Result<(), SiteRegistryError> {
    registry.validate_against_static_baseline(SiteRegistry::bundled())?;
    let _ = ACTIVE_REGISTRY.set(registry);
    Ok(())
}

/// Returns the active process-wide [`SiteRegistry`] (defaults to the compile-time bundled catalog).
pub fn active_site_registry() -> &'static SiteRegistry {
    ACTIVE_REGISTRY.get_or_init(|| SiteRegistry::bundled().clone())
}

/// Returns the active slice of all registered specialized [`SiteSpec`] entries.
pub fn site_registry() -> &'static [SiteSpec] {
    active_site_registry().sites()
}

/// Looks up a registered specialized site adapter specification by `site_id`.
pub fn find_site_spec(site_id: &str) -> Option<&'static SiteSpec> {
    active_site_registry().find_site(site_id)
}

/// Returns `true` strictly when `host` appears in the immutable compile-time static manifest
/// egress allowlist (`SiteRegistry::bundled()`). Runtime overrides can never expand this set.
pub fn is_allowed_egress_host(host: &str) -> bool {
    SiteRegistry::bundled().is_allowed_egress_host(host)
}

/// Returns `true` strictly when `host` matches the immutable compile-time static manifest
/// egress host declared for `site_id` (`SiteRegistry::bundled()`).
pub fn is_allowed_site_egress_host(site_id: &str, host: &str) -> bool {
    SiteRegistry::bundled().is_allowed_site_egress_host(site_id, host)
}

/// Collects the deduplicated sorted list of primary outbound HTTPS `api_host`s for `package_id`.
pub fn package_egress_hosts(package_id: &str) -> Vec<&'static str> {
    SiteRegistry::bundled().package_egress_hosts(package_id)
}

/// Collects the deduplicated sorted list of `site_id`s belonging to `package_id`.
pub fn package_site_ids(package_id: &str) -> Vec<&'static str> {
    active_site_registry().package_site_ids(package_id)
}

/// Collects the deduplicated sorted list of every static manifest outbound HTTPS egress host.
pub fn all_allowed_egress_hosts() -> Vec<&'static str> {
    SiteRegistry::bundled().all_allowed_egress_hosts()
}

fn is_valid_host_lookup_token(trimmed: &str) -> bool {
    !trimmed.is_empty()
        && !trimmed.contains(':')
        && !trimmed.contains('/')
        && !trimmed.contains('@')
        && !trimmed.chars().any(char::is_control)
}

fn read_bounded_utf8<R: std::io::Read>(
    reader: R,
    max_bytes: usize,
) -> Result<String, SiteRegistryError> {
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    reader.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(SiteRegistryError::FileTooLarge { max_bytes });
    }
    String::from_utf8(buf).map_err(|_| {
        SiteRegistryError::Validation("sites catalog file must be valid UTF-8".to_owned())
    })
}

fn parse_env_sites_path(raw: Option<OsString>) -> Result<Option<PathBuf>, SiteRegistryError> {
    let Some(raw_os) = raw else {
        return Ok(None);
    };
    if raw_os.is_empty() {
        return Ok(None);
    }
    let Some(raw_str) = raw_os.to_str() else {
        return Err(SiteRegistryError::Validation(format!(
            "{ENV_SITES_CONFIG_PATH} must be valid UTF-8"
        )));
    };
    if raw_str.chars().any(char::is_control) {
        return Err(SiteRegistryError::Validation(format!(
            "{ENV_SITES_CONFIG_PATH} must not contain control characters"
        )));
    }
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(PathBuf::from(trimmed)))
}

fn validate_site_entry(entry: RawSiteEntry) -> Result<SiteSpec, SiteRegistryError> {
    validate_site_id(&entry.site_id)?;
    let site_id = entry.site_id;
    validate_display_name(&site_id, &entry.display_name)?;
    if entry.package_id != PLUGIN_ID && entry.package_id != PLUGIN_EXT_ID {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': unsupported package_id '{}'",
            entry.package_id
        )));
    }

    let api_host = validate_https_base_url(&site_id, "api_base_url", &entry.api_base_url)?;
    let web_host = validate_https_base_url(&site_id, "web_base_url", &entry.web_base_url)?;
    if entry.alternate_domains.len() > 16 {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': alternate_domains exceeds limit 16"
        )));
    }

    let mut allowed_hosts = Vec::with_capacity(2 + entry.alternate_domains.len());
    let mut allowed_seen = BTreeSet::new();
    for host in [&api_host, &web_host] {
        if allowed_seen.insert(host.clone()) {
            allowed_hosts.push(host.clone());
        }
    }
    let mut alt_seen = BTreeSet::new();
    let mut alternate_domains = Vec::with_capacity(entry.alternate_domains.len());
    for raw_alt in entry.alternate_domains {
        let host = validate_public_dns_host(&site_id, "alternate_domains", &raw_alt)?;
        if !alt_seen.insert(host.clone()) {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': duplicate alternate domain '{host}'"
            )));
        }
        if allowed_seen.insert(host.clone()) {
            allowed_hosts.push(host.clone());
        }
        alternate_domains.push(host);
    }

    validate_endpoints(&site_id, entry.protocol_family, &entry.endpoints)?;
    validate_auth(&site_id, &entry.auth)?;
    validate_headers(&site_id, &entry.auth, &entry.headers)?;
    validate_category_map(&site_id, &entry.category_map)?;
    validate_sort_map(&site_id, &entry.sort_map)?;
    validate_rate_limit(&site_id, entry.rate_limit)?;

    Ok(SiteSpec {
        site_id,
        display_name: entry.display_name,
        package_id: entry.package_id,
        protocol_family: entry.protocol_family,
        api_base_url: entry.api_base_url,
        web_base_url: entry.web_base_url,
        alternate_domains,
        api_host,
        web_host,
        allowed_hosts,
        endpoints: entry.endpoints,
        auth: entry.auth,
        headers: entry.headers,
        category_map: entry.category_map,
        sort_map: entry.sort_map,
        rate_limit: entry.rate_limit,
    })
}

fn validate_site_id(site_id: &str) -> Result<(), SiteRegistryError> {
    if site_id.is_empty()
        || site_id.len() > 64
        || !site_id
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        || !site_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(SiteRegistryError::Validation(format!(
            "invalid site_id '{site_id}'"
        )));
    }
    Ok(())
}

fn validate_display_name(site_id: &str, name: &str) -> Result<(), SiteRegistryError> {
    if name.trim().is_empty()
        || name.len() > 128
        || name.trim() != name
        || name.chars().any(char::is_control)
    {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': invalid display_name"
        )));
    }
    Ok(())
}

fn validate_https_base_url(
    site_id: &str,
    field: &str,
    raw: &str,
) -> Result<String, SiteRegistryError> {
    // Check the original authority before a URL parser can normalize an explicit
    // default port, empty userinfo, backslashes or dot segments away.
    let host = raw.strip_prefix("https://").ok_or_else(|| {
        SiteRegistryError::Validation(format!(
            "site '{site_id}': {field} must be a bare https origin"
        ))
    })?;
    validate_public_dns_host(site_id, field, host)
}

fn validate_public_dns_host(
    site_id: &str,
    field: &str,
    raw: &str,
) -> Result<String, SiteRegistryError> {
    let host = raw.trim().to_ascii_lowercase();
    if host.is_empty()
        || host.len() > 253
        || host != raw
        || host.starts_with('.')
        || host.ends_with('.')
        || host.parse::<IpAddr>().is_ok()
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': invalid public host in {field}"
        )));
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|lbl| {
            lbl.is_empty() || lbl.len() > 63 || lbl.starts_with('-') || lbl.ends_with('-')
        })
    {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': invalid DNS labels '{host}' in {field}"
        )));
    }
    let tld = *labels.last().unwrap_or(&"");
    let valid_tld = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase()))
        || (tld.len() >= 5
            && tld.starts_with("xn--")
            && tld[4..].bytes().all(|b| b.is_ascii_alphanumeric()));
    if !valid_tld
        || FORBIDDEN_TLDS.contains(&tld)
        || labels
            .iter()
            .any(|lbl| matches!(*lbl, "onion" | "i2p" | "localhost"))
    {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': forbidden non-public domain '{host}' in {field}"
        )));
    }
    Ok(host)
}

fn validate_decoded_path_segments(
    site_id: &str,
    field: &str,
    segment_path: &str,
) -> Result<(), SiteRegistryError> {
    let mut decoded = segment_path.to_owned();
    for _ in 0..3 {
        if decoded.contains('\\')
            || decoded.contains("://")
            || decoded.starts_with("//")
            || decoded.contains('?')
            || decoded.contains('#')
            || decoded.chars().any(|c| c.is_control() || c.is_whitespace())
            || decoded.split('/').any(|seg| seg == "." || seg == "..")
        {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': unsafe relative path '{segment_path}' in {field}"
            )));
        }
        let next = percent_decode_str(&decoded)
            .decode_utf8()
            .map_err(|_| {
                SiteRegistryError::Validation(format!(
                    "site '{site_id}': non-utf8 percent-encoding in {field}"
                ))
            })?
            .into_owned();
        if next == decoded && !decoded.contains('%') {
            return Ok(());
        }
        decoded = next;
    }
    Err(SiteRegistryError::Validation(format!(
        "site '{site_id}': ambiguous percent-encoding in {field}"
    )))
}

fn validate_relative_path(
    site_id: &str,
    field: &str,
    path: &str,
    allow_query: bool,
    allow_fragment: bool,
) -> Result<(), SiteRegistryError> {
    if path.is_empty()
        || path.len() > 256
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.contains("://")
        || path.contains('\\')
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': unsafe relative path '{path}' in {field}"
        )));
    }
    if !allow_fragment && path.contains('#') {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': fragment '#' is forbidden in {field}"
        )));
    }
    if !allow_query && path.contains('?') {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': query '?' is forbidden in {field}"
        )));
    }

    let (before_frag, frag_opt) = match path.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (path, None),
    };
    let (path_part, query_opt) = match before_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (before_frag, None),
    };

    validate_decoded_path_segments(site_id, field, path_part)?;

    if let Some(frag) = frag_opt {
        if !frag.starts_with('/') || frag.contains('?') || frag.contains('#') {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': unsafe fragment '#{frag}' in {field}"
            )));
        }
        validate_decoded_path_segments(site_id, field, frag)?;
    }

    if let Some(query) = query_opt {
        if query.is_empty() || query.contains('?') || query.contains('#') {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': malformed query in {field}"
            )));
        }
        for pair in query.split('&') {
            let key = pair.split_once('=').map_or(pair, |(k, _)| k);
            validate_param_name(site_id, field, key)?;
        }
    }

    Ok(())
}

fn validate_param_name(site_id: &str, field: &str, name: &str) -> Result<(), SiteRegistryError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || FORBIDDEN_PARAM_NAMES.contains(&name.to_ascii_lowercase().as_str())
    {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': invalid query param name '{name}' in {field}"
        )));
    }
    Ok(())
}

fn validate_endpoints(
    site_id: &str,
    family: ProtocolFamily,
    ep: &EndpointsConfig,
) -> Result<(), SiteRegistryError> {
    validate_relative_path(
        site_id,
        "endpoints.search_path",
        &ep.search_path,
        false,
        false,
    )?;
    validate_relative_path(
        site_id,
        "endpoints.details_path_template",
        &ep.details_path_template,
        true,
        true,
    )?;
    validate_relative_path(
        site_id,
        "endpoints.download_path_template",
        &ep.download_path_template,
        true,
        false,
    )?;
    if ep.details_path_template.matches("{id}").count() != 1 {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': details_path_template must include '{{id}}'"
        )));
    }
    if ep.download_path_template.matches("{id}").count() != 1
        || ep.download_path_template.matches("{filename}").count() > 1
    {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': download_path_template must include '{{id}}'"
        )));
    }

    let qp = &ep.query_params;
    validate_param_name(site_id, "query_params.keyword", &qp.keyword)?;
    validate_param_name(site_id, "query_params.page", &qp.page)?;
    if qp.page_index_base > 1 {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': query_params.page_index_base must be 0 or 1"
        )));
    }
    for (field, opt) in [
        ("query_params.imdb", qp.imdb.as_deref()),
        ("query_params.tmdb", qp.tmdb.as_deref()),
        ("query_params.limit", qp.limit.as_deref()),
        ("query_params.category", qp.category.as_deref()),
        ("query_params.sort", qp.sort.as_deref()),
        (
            "query_params.search_area_param",
            qp.search_area_param.as_deref(),
        ),
    ] {
        if let Some(val) = opt {
            validate_param_name(site_id, field, val)?;
        }
    }
    for (field, opt) in [
        (
            "query_params.search_area_keyword",
            qp.search_area_keyword.as_deref(),
        ),
        (
            "query_params.search_area_imdb",
            qp.search_area_imdb.as_deref(),
        ),
    ] {
        if let Some(val) = opt
            && (val.is_empty() || val.len() > 32 || val.chars().any(char::is_control))
        {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': invalid {field}"
            )));
        }
    }
    if qp.static_params.len() > 16 {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': query_params.static_params exceeds limit 16"
        )));
    }
    for (k, v) in &qp.static_params {
        validate_param_name(site_id, "query_params.static_params", k)?;
        if v.len() > 128 || v.chars().any(char::is_control) {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': invalid static_params value for '{k}'"
            )));
        }
    }
    if family == ProtocolFamily::NexusphpHtmlSpecialized && ep.html_parser_variant.is_none() {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': nexusphp_html_specialized requires endpoints.html_parser_variant"
        )));
    }
    Ok(())
}

fn validate_header_name(site_id: &str, field: &str, name: &str) -> Result<(), SiteRegistryError> {
    if name.is_empty()
        || name.len() > 64
        || TRANSPORT_HEADERS.contains(&name.to_ascii_lowercase().as_str())
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': invalid header name '{name}' in {field}"
        )));
    }
    Ok(())
}

fn validate_auth(site_id: &str, auth: &AuthConfig) -> Result<(), SiteRegistryError> {
    let expected_slot = format!("pt.{site_id}.credentials");
    if auth.slot != expected_slot {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': auth.slot '{}' must equal '{expected_slot}'",
            auth.slot
        )));
    }
    let requirement = match auth.mode {
        AuthMode::ApiKeyHeader => AuthRequirement::ApiKey,
        AuthMode::BearerOrApiKey => AuthRequirement::TokenOrApiKey,
        AuthMode::CookieOnly => AuthRequirement::Cookie,
        AuthMode::ApiKeyOrCookie => AuthRequirement::CookieOrApiKey,
        AuthMode::BearerOrCookie => AuthRequirement::CookieOrToken,
    };
    if auth.requirement != requirement {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': auth.mode and auth.requirement disagree"
        )));
    }
    if auth.api_key_header.is_none()
        && matches!(auth.mode, AuthMode::ApiKeyHeader | AuthMode::ApiKeyOrCookie)
    {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': auth.mode {:?} requires auth.api_key_header",
            auth.mode
        )));
    }
    let mut seen = BTreeSet::new();
    for name in [auth.api_key_header.as_deref(), auth.csrf_header.as_deref()]
        .into_iter()
        .flatten()
    {
        validate_header_name(site_id, "auth", name)?;
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "cookie" | "authorization" | "user-agent" | "accept" | "content-type"
        ) || !seen.insert(lower)
        {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': reserved or duplicate authentication header"
            )));
        }
    }
    Ok(())
}

fn validate_headers(
    site_id: &str,
    auth: &AuthConfig,
    headers: &BTreeMap<String, String>,
) -> Result<(), SiteRegistryError> {
    if headers.len() > 16 {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': headers exceeds limit 16"
        )));
    }
    let mut seen_lower = BTreeSet::new();
    for (name, val) in headers {
        validate_header_name(site_id, "headers", name)?;
        let lower = name.to_ascii_lowercase();
        if !seen_lower.insert(lower.clone()) {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': duplicate static header '{name}' (case-insensitive collision)"
            )));
        }
        if FORBIDDEN_STATIC_HEADERS.contains(&lower.as_str()) {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': header '{name}' is forbidden in static headers"
            )));
        }
        if auth
            .api_key_header
            .as_deref()
            .is_some_and(|hdr| hdr.eq_ignore_ascii_case(name))
        {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': static header '{name}' collides with auth.api_key_header"
            )));
        }
        if auth
            .csrf_header
            .as_deref()
            .is_some_and(|hdr| hdr.eq_ignore_ascii_case(name))
        {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': static header '{name}' collides with auth.csrf_header"
            )));
        }
        if val.is_empty() || val.len() > 256 || val.chars().any(char::is_control) {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': invalid header value for '{name}'"
            )));
        }
    }
    Ok(())
}

fn validate_category_map(site_id: &str, map: &CategoryMap) -> Result<(), SiteRegistryError> {
    for (key, val) in [
        ("all", &map.all),
        ("movie", &map.movie),
        ("tv", &map.tv),
        ("music", &map.music),
    ] {
        if val.len() > 128 || val.chars().any(char::is_control) {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': invalid category_map.{key}"
            )));
        }
    }
    Ok(())
}

fn validate_sort_map(
    site_id: &str,
    sort_map: &BTreeMap<String, String>,
) -> Result<(), SiteRegistryError> {
    if sort_map.len() > 16 {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': sort_map exceeds limit 16"
        )));
    }
    for (k, v) in sort_map {
        if k.is_empty()
            || k.len() > 64
            || k.chars().any(|c| c.is_control() || c.is_whitespace())
            || v.is_empty()
            || v.len() > 64
            || v.chars().any(char::is_control)
        {
            return Err(SiteRegistryError::Validation(format!(
                "site '{site_id}': invalid sort_map entry '{k}'"
            )));
        }
    }
    Ok(())
}

fn validate_rate_limit(site_id: &str, rl: RateLimitConfig) -> Result<(), SiteRegistryError> {
    if !(500..=60_000).contains(&rl.min_interval_ms) {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': rate_limit.min_interval_ms {} out of bounds 500..=60000",
            rl.min_interval_ms
        )));
    }
    if !(1..=300).contains(&rl.base_cooldown_secs)
        || !(1..=300).contains(&rl.max_cooldown_secs)
        || rl.base_cooldown_secs > rl.max_cooldown_secs
    {
        return Err(SiteRegistryError::Validation(format!(
            "site '{site_id}': invalid cooldown bounds base={} max={}",
            rl.base_cooldown_secs, rl.max_cooldown_secs
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::MediaType;
    use serde_json::json;

    #[test]
    fn bundled_sites_v1_loads_all_15_sites_with_complete_declarative_fields() {
        let reg = SiteRegistry::bundled();
        assert_eq!(reg.schema_version(), 1);
        assert_eq!(reg.catalog_kind(), SITES_CATALOG_KIND);
        assert_eq!(reg.sites().len(), 15);

        let expected_ids = [
            "colapt",
            "haidan",
            "hdarea",
            "hddolby",
            "hdwing",
            "hxpt",
            "milkie",
            "mteam",
            "piggo",
            "rousipro",
            "stageabove",
            "sunnypt",
            "torrentleech",
            "yemapt",
            "zhuque",
        ];
        let actual_ids: Vec<&str> = reg.sites().iter().map(|s| s.site_id.as_str()).collect();
        assert_eq!(actual_ids, expected_ids);

        assert_eq!(reg.package_egress_hosts(PLUGIN_ID).len(), 8);
        assert_eq!(reg.package_egress_hosts(PLUGIN_EXT_ID).len(), 7);

        for spec in reg.sites() {
            assert_eq!(spec.auth.slot, format!("pt.{}.credentials", spec.site_id));
            assert!(spec.allowed_hosts.contains(&spec.api_host));
            assert!(spec.allowed_hosts.contains(&spec.web_host));
            for alt in &spec.alternate_domains {
                assert!(spec.allowed_hosts.contains(alt));
            }
            assert!(spec.endpoints.details_path_template.contains("{id}"));
            assert!(spec.endpoints.download_path_template.contains("{id}"));
            assert!(!spec.headers.is_empty());
            assert!(spec.sort_for("default").is_some());
            assert!(spec.sort_for("seeders").is_some());
            assert!(spec.sort_for("size").is_some());
            assert!(spec.rate_limit.min_interval_ms >= 500);
            assert!(spec.rate_limit.base_cooldown_secs <= spec.rate_limit.max_cooldown_secs);
            assert_ne!(spec.category_for(MediaType::Movie), "");
            assert_ne!(spec.category_for(MediaType::Tv), "");
            assert_ne!(spec.category_for(MediaType::Music), "");
        }
    }

    #[test]
    fn rejects_invalid_sites_catalog_variants_and_host_cap_overflow() {
        let base: Value = serde_json::from_str(BUNDLED_SITES_V1_JSON).unwrap();

        // 1. Wrong schema_version.
        let mut bad_ver = base.clone();
        bad_ver["schema_version"] = json!(2);
        assert!(SiteRegistry::from_json_str(&bad_ver.to_string()).is_err());

        // 2. Unknown top-level field (deny_unknown_fields).
        let mut unknown = base.clone();
        unknown["unexpected"] = json!(true);
        assert!(SiteRegistry::from_json_str(&unknown.to_string()).is_err());

        // 3. Unsorted site_ids.
        let mut unsorted = base.clone();
        unsorted["sites"].as_array_mut().unwrap().swap(0, 1);
        assert!(SiteRegistry::from_json_str(&unsorted.to_string()).is_err());

        // 4. Non-HTTPS or forbidden private domain.
        let mut bad_url = base.clone();
        bad_url["sites"][0]["api_base_url"] = json!("http://colapt.org");
        assert!(SiteRegistry::from_json_str(&bad_url.to_string()).is_err());

        let mut bad_alt = base.clone();
        bad_alt["sites"][0]["alternate_domains"] = json!(["tracker.local"]);
        assert!(SiteRegistry::from_json_str(&bad_alt.to_string()).is_err());

        // 5. Static credential header forbidden.
        let mut secret_hdr = base.clone();
        secret_hdr["sites"][0]["headers"]["Cookie"] = json!("sid=abc");
        assert!(SiteRegistry::from_json_str(&secret_hdr.to_string()).is_err());

        // 6. Mismatched auth.slot.
        let mut bad_slot = base.clone();
        bad_slot["sites"][0]["auth"]["slot"] = json!("pt.other.credentials");
        assert!(SiteRegistry::from_json_str(&bad_slot.to_string()).is_err());

        // 7. Path traversal in endpoint template.
        let mut bad_path = base.clone();
        bad_path["sites"][0]["endpoints"]["details_path_template"] = json!("/../details/{id}");
        assert!(SiteRegistry::from_json_str(&bad_path.to_string()).is_err());

        // 8. Package egress host cap (> 8 hosts in core package).
        let mut overflow = base.clone();
        overflow["sites"][0]["package_id"] = json!(PLUGIN_ID);
        assert!(SiteRegistry::from_json_str(&overflow.to_string()).is_err());
    }

    #[test]
    fn manifest_egress_allowlist_drift_detection_fails_closed() {
        let reg = SiteRegistry::bundled();
        let valid_core = json!({
            "manifest_version": 1,
            "plugin_id": PLUGIN_ID,
            "egress_allowlist": reg
                .package_egress_hosts(PLUGIN_ID)
                .into_iter()
                .map(|domain| json!({
                    "domain": domain,
                    "port": 443,
                    "purpose": "search_and_fetch"
                }))
                .collect::<Vec<_>>()
        });
        assert!(
            reg.verify_manifest_egress_allowlist(PLUGIN_ID, &valid_core.to_string())
                .is_ok()
        );

        // Drift: missing one domain.
        let mut missing = valid_core.clone();
        missing["egress_allowlist"].as_array_mut().unwrap().pop();
        assert!(
            reg.verify_manifest_egress_allowlist(PLUGIN_ID, &missing.to_string())
                .is_err()
        );

        // Drift: non-v1 manifest_version.
        let mut v2 = valid_core.clone();
        v2["manifest_version"] = json!(2);
        assert!(
            reg.verify_manifest_egress_allowlist(PLUGIN_ID, &v2.to_string())
                .is_err()
        );

        // Drift: non-443 port.
        let mut bad_port = valid_core;
        bad_port["egress_allowlist"][0]["port"] = json!(8443);
        assert!(
            reg.verify_manifest_egress_allowlist(PLUGIN_ID, &bad_port.to_string())
                .is_err()
        );
    }

    #[test]
    fn runtime_override_enforces_static_manifest_egress_allowlist_fail_closed() {
        let base: Value = serde_json::from_str(BUNDLED_SITES_V1_JSON).unwrap();

        // 1. Valid override keeping static manifest hosts and tuning non-egress fields succeeds.
        let mut valid = base.clone();
        let mteam = valid["sites"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["site_id"] == "mteam")
            .unwrap();
        mteam["endpoints"]["search_path"] = json!("/api/v2/torrent/search-tuned");
        mteam["headers"]["X-Custom-Client"] = json!("LanDrive-Override");
        assert!(SiteRegistry::from_override_json_str(&valid.to_string()).is_ok());

        // 2. Substituting an unapproved external domain fails closed.
        let mut external = base.clone();
        let mteam = external["sites"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["site_id"] == "mteam")
            .unwrap();
        mteam["api_base_url"] = json!("https://attacker.example.com");
        let err = SiteRegistry::from_override_json_str(&external.to_string()).unwrap_err();
        assert!(
            err.to_string().contains("egress_allowlist"),
            "unexpected error: {err}"
        );

        // 3. Substituting an alternate domain not in static manifest egress_allowlist fails closed.
        let mut alt_api = base.clone();
        let mteam = alt_api["sites"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["site_id"] == "mteam")
            .unwrap();
        mteam["api_base_url"] = json!("https://api.m-team.io");
        assert!(SiteRegistry::from_override_json_str(&alt_api.to_string()).is_err());

        // 4. Cross-site credential redirection (mteam -> zhuque.in) fails closed.
        let mut cross_site = base.clone();
        let mteam = cross_site["sites"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["site_id"] == "mteam")
            .unwrap();
        mteam["api_base_url"] = json!("https://zhuque.in");
        assert!(SiteRegistry::from_override_json_str(&cross_site.to_string()).is_err());

        // 5. Injecting an unapproved domain into web_base_url or alternate_domains fails closed.
        let mut bad_web = base.clone();
        bad_web["sites"][0]["web_base_url"] = json!("https://evil.example.org");
        assert!(SiteRegistry::from_override_json_str(&bad_web.to_string()).is_err());

        let mut bad_alt = base.clone();
        bad_alt["sites"][0]["alternate_domains"] = json!(["evil.example.org"]);
        assert!(SiteRegistry::from_override_json_str(&bad_alt.to_string()).is_err());

        // 6. Adding an undeclared site fails closed.
        let mut extra_site = base.clone();
        let mut cloned = extra_site["sites"][0].clone();
        cloned["site_id"] = json!("aaa-undeclared");
        cloned["auth"]["slot"] = json!("pt.aaa-undeclared.credentials");
        extra_site["sites"]
            .as_array_mut()
            .unwrap()
            .insert(0, cloned);
        assert!(SiteRegistry::from_override_json_str(&extra_site.to_string()).is_err());

        // 7. Reassigning a site's package_id fails closed.
        let mut moved_pkg = base;
        let milkie = moved_pkg["sites"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["site_id"] == "milkie")
            .unwrap();
        milkie["package_id"] = json!(PLUGIN_ID);
        // Remove another core site so package cap (<= 8) passes and baseline check catches package change.
        moved_pkg["sites"]
            .as_array_mut()
            .unwrap()
            .retain(|s| s["site_id"] != "zhuque");
        assert!(SiteRegistry::from_override_json_str(&moved_pkg.to_string()).is_err());

        // 8. Static egress lookup strictly enforces manifest api_host allowlist.
        assert!(is_allowed_egress_host("api.m-team.cc"));
        assert!(!is_allowed_egress_host("api.m-team.io"));
        assert!(!is_allowed_egress_host("kp.m-team.cc"));
        assert!(!is_allowed_egress_host("attacker.example.com"));
        assert!(is_allowed_site_egress_host("mteam", "api.m-team.cc"));
        assert!(!is_allowed_site_egress_host("mteam", "zhuque.in"));
        assert!(!is_allowed_site_egress_host("mteam", "api.m-team.io"));
    }

    #[test]
    fn from_path_enforces_regular_file_bounded_read_and_safe_env_paths() {
        // 1. Infinite stream is bounded strictly at MAX_SITES_CONFIG_BYTES + 1 bytes (no OOM).
        let infinite = std::io::repeat(b'a');
        assert!(matches!(
            read_bounded_utf8(infinite, MAX_SITES_CONFIG_BYTES),
            Err(SiteRegistryError::FileTooLarge {
                max_bytes: MAX_SITES_CONFIG_BYTES
            })
        ));

        // 2. Exact boundary succeeds while max + 1 fails before JSON parsing.
        let exact = vec![b' '; MAX_SITES_CONFIG_BYTES];
        assert_eq!(
            read_bounded_utf8(std::io::Cursor::new(exact), MAX_SITES_CONFIG_BYTES)
                .unwrap()
                .len(),
            MAX_SITES_CONFIG_BYTES
        );
        let over_by_one = vec![b' '; MAX_SITES_CONFIG_BYTES + 1];
        assert!(matches!(
            read_bounded_utf8(std::io::Cursor::new(over_by_one), MAX_SITES_CONFIG_BYTES),
            Err(SiteRegistryError::FileTooLarge { .. })
        ));

        // 3. Invalid UTF-8 bytes fail closed.
        assert!(matches!(
            read_bounded_utf8(std::io::Cursor::new(vec![0xff, 0xfe]), 64),
            Err(SiteRegistryError::Validation(_))
        ));

        // 4. Temp directory tests for from_path: directory, oversized file, invalid UTF-8, valid override.
        let unique = format!(
            "landrive-pt-sites-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let temp_dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&temp_dir).unwrap();

        // Directory is rejected as non-regular file.
        assert!(matches!(
            SiteRegistry::from_path(&temp_dir),
            Err(SiteRegistryError::Validation(_))
        ));

        // Oversized regular file is rejected with FileTooLarge before JSON parsing.
        let big_file = temp_dir.join("oversized.json");
        std::fs::write(&big_file, vec![b' '; MAX_SITES_CONFIG_BYTES + 1]).unwrap();
        assert!(matches!(
            SiteRegistry::from_path(&big_file),
            Err(SiteRegistryError::FileTooLarge { .. })
        ));

        // Non-UTF-8 file is rejected.
        let bad_utf8 = temp_dir.join("bad-utf8.json");
        std::fs::write(&bad_utf8, [0xff_u8, 0xfe, 0xfd]).unwrap();
        assert!(matches!(
            SiteRegistry::from_path(&bad_utf8),
            Err(SiteRegistryError::Validation(_))
        ));

        // Valid regular file passes, while unapproved domain override file fails closed.
        let ok_file = temp_dir.join("valid-sites.v1.json");
        std::fs::write(&ok_file, BUNDLED_SITES_V1_JSON).unwrap();
        assert_eq!(SiteRegistry::from_path(&ok_file).unwrap().sites().len(), 15);

        let mut evil: Value = serde_json::from_str(BUNDLED_SITES_V1_JSON).unwrap();
        evil["sites"][0]["api_base_url"] = json!("https://attacker.example.com");
        let evil_file = temp_dir.join("evil-sites.v1.json");
        std::fs::write(&evil_file, evil.to_string()).unwrap();
        assert!(matches!(
            SiteRegistry::from_path(&evil_file),
            Err(SiteRegistryError::Validation(_))
        ));

        #[cfg(unix)]
        {
            // Symlink and special character device (/dev/zero) are rejected without blocking/OOM.
            let link_path = temp_dir.join("sites-link.json");
            std::os::unix::fs::symlink(&ok_file, &link_path).unwrap();
            assert!(matches!(
                SiteRegistry::from_path(&link_path),
                Err(SiteRegistryError::Validation(_))
            ));
            let dev_zero = Path::new("/dev/zero");
            if dev_zero.exists() {
                assert!(matches!(
                    SiteRegistry::from_path(dev_zero),
                    Err(SiteRegistryError::Validation(_))
                ));
            }
        }

        let _ = std::fs::remove_dir_all(&temp_dir);

        // 5. Env path parsing rejects control characters and non-UTF-8 OS strings.
        assert_eq!(parse_env_sites_path(None).unwrap(), None);
        assert_eq!(
            parse_env_sites_path(Some(OsString::from("   "))).unwrap(),
            None
        );
        assert!(parse_env_sites_path(Some(OsString::from("sites.json\n"))).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let invalid = OsString::from_vec(vec![b'a', 0xff, b'b']);
            assert!(parse_env_sites_path(Some(invalid)).is_err());
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt as _;
            let invalid = OsString::from_wide(&[u16::from(b'a'), 0xD800, u16::from(b'b')]);
            assert!(parse_env_sites_path(Some(invalid)).is_err());
        }
    }

    #[test]
    fn rejects_ambiguous_origins_and_auth_header_bindings() {
        let base: Value = serde_json::from_str(BUNDLED_SITES_V1_JSON).unwrap();
        let host = &SiteRegistry::bundled().sites()[0].api_host;
        for origin in [
            format!("https://{host}:443"),
            format!("https://@{host}"),
            format!("https://{host}/."),
            format!("https://{host}\\"),
        ] {
            let mut catalog = base.clone();
            catalog["sites"][0]["api_base_url"] = json!(origin);
            assert!(SiteRegistry::from_override_json_str(&catalog.to_string()).is_err());
        }
        for header in [
            "HOST",
            "Proxy-Authorization",
            "Connection",
            "Content-Length",
            "User-Agent",
            "Cookie",
            "TE",
            "X-A\r\n",
        ] {
            let mut catalog = base.clone();
            catalog["sites"][0]["auth"]["api_key_header"] = json!(header);
            assert!(SiteRegistry::from_json_str(&catalog.to_string()).is_err());
        }
        let mut catalog = base;
        catalog["sites"][0]["auth"]["csrf_header"] = json!("X-API-Key");
        assert!(SiteRegistry::from_json_str(&catalog.to_string()).is_err());
    }

    #[test]
    fn rejects_query_injection_encoded_traversal_and_colliding_headers() {
        let base: Value = serde_json::from_str(BUNDLED_SITES_V1_JSON).unwrap();

        // 1. Unencoded query parameter / path segment injection keys are rejected.
        for bad_param in [
            "a=1&passkey",
            "../admin",
            "..",
            ".",
            "foo?bar",
            "foo#frag",
            "foo/bar",
            "foo%26bar",
            "passkey",
        ] {
            let mut mutated = base.clone();
            mutated["sites"][0]["endpoints"]["query_params"]["keyword"] = json!(bad_param);
            assert!(
                SiteRegistry::from_json_str(&mutated.to_string()).is_err(),
                "must reject query param '{bad_param}'"
            );
        }

        // 2. search_path forbids `?` and `#`.
        for bad_search_path in [
            "/torrents.php?foo=1",
            "/torrents.php#frag",
            "/foo/..?x=1",
            "/%2e%2e/admin",
            "/%252e%252e/admin",
            "/%25252e%25252e/admin",
            "/%2525252fadmin",
            "/malformed/%xx",
            "/foo/./bar",
            "/foo/%2e/bar",
            "/foo%5c..%5cadmin",
        ] {
            let mut mutated = base.clone();
            mutated["sites"][0]["endpoints"]["search_path"] = json!(bad_search_path);
            assert!(
                SiteRegistry::from_json_str(&mutated.to_string()).is_err(),
                "must reject search_path '{bad_search_path}'"
            );
        }

        // 3. details_path_template & download_path_template reject traversal before `?`,
        //    percent-encoded traversal, fragment traversal, and credential query keys.
        for bad_details in [
            "/foo/..?id={id}",
            "/foo/.?id={id}",
            "/%2e%2e/details.php?id={id}",
            "/%252e%252e/details.php?id={id}",
            "/details.php?id={id}&passkey=leak",
            "/#/torrent/../admin/{id}",
            "/#/torrent/%2e%2e/admin/{id}",
        ] {
            let mut mutated = base.clone();
            mutated["sites"][0]["endpoints"]["details_path_template"] = json!(bad_details);
            assert!(
                SiteRegistry::from_json_str(&mutated.to_string()).is_err(),
                "must reject details_path_template '{bad_details}'"
            );
        }

        let mut bad_dl_frag = base.clone();
        bad_dl_frag["sites"][0]["endpoints"]["download_path_template"] =
            json!("/download.php?id={id}#frag");
        assert!(SiteRegistry::from_json_str(&bad_dl_frag.to_string()).is_err());

        // 4. Static headers colliding with auth.api_key_header or auth.csrf_header (case-insensitive)
        //    or transport-managed headers or case-insensitive duplicates are rejected.
        let mut collide_api_key = base.clone();
        let mteam = collide_api_key["sites"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["site_id"] == "mteam")
            .unwrap();
        mteam["auth"]["api_key_header"] = json!("X-Custom-Auth");
        mteam["headers"]["x-custom-auth"] = json!("leaked");
        assert!(SiteRegistry::from_json_str(&collide_api_key.to_string()).is_err());

        let mut collide_csrf = base.clone();
        let zhuque = collide_csrf["sites"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["site_id"] == "zhuque")
            .unwrap();
        zhuque["auth"]["csrf_header"] = json!("X-Custom-Csrf");
        zhuque["headers"]["x-custom-csrf"] = json!("static-csrf");
        assert!(SiteRegistry::from_json_str(&collide_csrf.to_string()).is_err());

        let mut dup_case = base.clone();
        dup_case["sites"][0]["headers"]["accept"] = json!("application/json");
        assert!(SiteRegistry::from_json_str(&dup_case.to_string()).is_err());

        let mut host_hdr = base;
        host_hdr["sites"][0]["headers"]["Host"] = json!("evil.example.com");
        assert!(SiteRegistry::from_json_str(&host_hdr.to_string()).is_err());
    }
}

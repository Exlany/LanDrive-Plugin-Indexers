//! Canonical normalized domain models, promo factor helpers, and URL sanitization.

use crate::rpc::contract::PluginErrorCode;
use crate::transport::TransportError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use url::Url;

pub(crate) const MAX_SEARCH_RESULTS: usize = 100;

/// Supported high-level media type filter.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaType {
    #[default]
    All,
    Movie,
    Tv,
    Music,
}

/// Validated search query passed into an L2/L3 site adapter.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearchQuery {
    pub site_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyword: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imdb_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmdb_id: Option<String>,
    #[serde(default)]
    pub media_type: MediaType,
    #[serde(default = "default_page")]
    pub page: u32,
    #[serde(default = "default_limit")]
    pub limit: u32,
}

const fn default_page() -> u32 {
    1
}

const fn default_limit() -> u32 {
    50
}

impl SearchQuery {
    /// Validates query bounds and identifier formats.
    ///
    /// # Errors
    /// Returns [`AdapterError::InvalidInput`] on empty queries or malformed IDs.
    pub fn validate(&mut self) -> Result<(), AdapterError> {
        self.site_id = self.site_id.trim().to_ascii_lowercase();
        if self.site_id.is_empty()
            || self.site_id.len() > 64
            || !self
                .site_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(AdapterError::InvalidInput(
                "site_id must be 1..=64 characters".to_owned(),
            ));
        }
        if let Some(kw) = &mut self.keyword {
            let trimmed = kw.trim().to_owned();
            if trimmed.is_empty() {
                self.keyword = None;
            } else if trimmed.chars().count() > 128 || trimmed.chars().any(char::is_control) {
                return Err(AdapterError::InvalidInput(
                    "keyword must be 1..=128 non-control characters".to_owned(),
                ));
            } else {
                *kw = trimmed;
            }
        }
        if let Some(imdb) = &mut self.imdb_id {
            let Some(norm) = normalize_imdb_id(imdb) else {
                return Err(AdapterError::InvalidInput(
                    "imdb_id must match ^tt[0-9]{7,12}$".to_owned(),
                ));
            };
            *imdb = norm;
        }
        if let Some(tmdb) = &mut self.tmdb_id {
            let Some(norm) = normalize_tmdb_id(tmdb) else {
                return Err(AdapterError::InvalidInput(
                    "tmdb_id must be 1..=12 ASCII digits".to_owned(),
                ));
            };
            *tmdb = norm;
        }
        if self.keyword.is_none() && self.imdb_id.is_none() && self.tmdb_id.is_none() {
            return Err(AdapterError::InvalidInput(
                "at least one of keyword, imdb_id, or tmdb_id is required".to_owned(),
            ));
        }
        if !(1..=20).contains(&self.page) {
            return Err(AdapterError::InvalidInput(
                "page must be within 1..=20".to_owned(),
            ));
        }
        if !(1..=MAX_SEARCH_RESULTS).contains(&(self.limit as usize)) {
            return Err(AdapterError::InvalidInput(
                "limit must be within 1..=100".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns the primary text term to send when an API accepts a single query string.
    pub fn primary_search_term(&self) -> &str {
        if let Some(imdb) = self.imdb_id.as_deref() {
            return imdb;
        }
        if let Some(kw) = self.keyword.as_deref() {
            return kw;
        }
        self.tmdb_id.as_deref().unwrap_or("")
    }
}

/// Normalized download/upload volume promotion factors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PromoFactors {
    /// Download volume percentage (`0`, `30`, `50`, `100`).
    pub download_percent: u16,
    /// Upload credit percentage (`100`, `200`).
    pub upload_percent: u16,
}

impl Default for PromoFactors {
    fn default() -> Self {
        Self::NORMAL
    }
}

impl PromoFactors {
    pub const NORMAL: Self = Self {
        download_percent: 100,
        upload_percent: 100,
    };
    pub const FREE: Self = Self {
        download_percent: 0,
        upload_percent: 100,
    };
    pub const TWO_X: Self = Self {
        download_percent: 100,
        upload_percent: 200,
    };
    pub const TWO_X_FREE: Self = Self {
        download_percent: 0,
        upload_percent: 200,
    };
    pub const HALF: Self = Self {
        download_percent: 50,
        upload_percent: 100,
    };
    pub const TWO_X_HALF: Self = Self {
        download_percent: 50,
        upload_percent: 200,
    };
    pub const THIRTY_PCT: Self = Self {
        download_percent: 30,
        upload_percent: 100,
    };

    /// Constructs clamped percentages from raw `(download_percent, upload_percent)`.
    pub fn from_percents(download_percent: u16, upload_percent: u16) -> Self {
        Self {
            download_percent: download_percent.min(100),
            upload_percent: upload_percent.min(1000),
        }
    }

    /// Constructs from floating factors (`0.0..=1.0` download, `0.0..=10.0` upload).
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub fn from_factors(download_factor: f64, upload_factor: f64) -> Self {
        let dl = (download_factor.clamp(0.0, 1.0) * 100.0).round() as u16;
        let ul = (upload_factor.clamp(0.0, 10.0) * 100.0).round() as u16;
        Self::from_percents(dl, ul)
    }

    /// Maps standard `NexusPHP` `sp_state` numeric codes (`1..=7`) to [`PromoFactors`].
    pub const fn from_nexusphp_sp_state(sp_state: u64) -> Self {
        match sp_state {
            2 => Self::FREE,
            3 => Self::TWO_X,
            4 => Self::TWO_X_FREE,
            5 => Self::HALF,
            6 => Self::TWO_X_HALF,
            7 => Self::THIRTY_PCT,
            _ => Self::NORMAL,
        }
    }

    /// Maps normalized promo label strings (`FREE`, `_2X_FREE`, `PERCENT_50`, `2X50%`, etc.).
    pub fn from_label(raw: &str) -> Self {
        let upper = raw.trim().to_ascii_uppercase().replace(['-', ' '], "_");
        match upper.as_str() {
            "FREE" | "FREELEECH" | "PRO_FREE" | "0%" => Self::FREE,
            "_2X_FREE" | "2X_FREE" | "2XFREE" | "TWOUPFREE" | "PRO_FREE2UP" | "2X_FREELEECH" => {
                Self::TWO_X_FREE
            }
            "PERCENT_50" | "HALF" | "50%" | "HALFDOWN" | "PRO_50PCTDOWN" | "PRO_50PCT" => {
                Self::HALF
            }
            "_2X_PERCENT_50" | "2X_PERCENT_50" | "2XHALF" | "2X50%" | "TWOUPHALFDOWN"
            | "PRO_50PCTDOWN2UP" => Self::TWO_X_HALF,
            "PERCENT_30" | "30%" | "THIRTYPERCENT" | "PRO_30PCTDOWN" => Self::THIRTY_PCT,
            "_2X" | "2X" | "2XUP" | "TWOUP" | "PRO_2UP" | "DOUBLE_UPLOAD" => Self::TWO_X,
            _ => Self::NORMAL,
        }
    }

    /// Floating-point download factor (`0.0..=1.0`).
    pub fn download_factor(self) -> f32 {
        f32::from(self.download_percent) / 100.0
    }

    /// Floating-point upload factor (`0.0..=10.0`).
    pub fn upload_factor(self) -> f32 {
        f32::from(self.upload_percent) / 100.0
    }
}

/// Normalized torrent search result emitted across all L2/L3 site adapters.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TorrentSearchResult {
    pub site_id: String,
    pub torrent_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    pub size_bytes: u64,
    pub seeders: u32,
    pub leechers: u32,
    pub download_percent: u16,
    pub upload_percent: u16,
    pub download_factor: f32,
    pub upload_factor: f32,
    pub hit_and_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imdb_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmdb_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
}

impl TorrentSearchResult {
    /// Clamps every string field to the strict bounds declared in `subscription-backend.output.schema.json`.
    pub fn clamp_fields(&mut self) {
        self.site_id = clamp_text(&self.site_id, 64);
        self.torrent_id = clamp_text(&self.torrent_id, 128);
        self.title = clamp_text(&self.title, 512);
        self.subtitle = self
            .subtitle
            .as_deref()
            .map(|s| clamp_text(s, 512))
            .filter(|s| !s.is_empty());
        self.published_at = self
            .published_at
            .as_deref()
            .map(|s| clamp_text(s, 64))
            .filter(|s| !s.is_empty());
        self.category = self
            .category
            .as_deref()
            .map(|s| clamp_text(s, 128))
            .filter(|s| !s.is_empty());
    }
}

/// Structured search payload returned inside [`crate::rpc::contract::PluginResponse::data`].
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SearchResponseData {
    pub site_id: String,
    pub protocol_family: String,
    pub total: usize,
    pub items: Vec<TorrentSearchResult>,
}

/// High-level L2 protocol families shared across L3 specialized site adapters.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolFamily {
    MteamV2,
    TnodeJson,
    NexusphpJson,
    NexusphpHtmlSpecialized,
    TorrentleechJson,
    MilkieV1,
}

impl ProtocolFamily {
    /// Canonical wire string name for diagnostics and response metadata.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MteamV2 => "mteam_v2",
            Self::TnodeJson => "tnode_json",
            Self::NexusphpJson => "nexusphp_json",
            Self::NexusphpHtmlSpecialized => "nexusphp_html_specialized",
            Self::TorrentleechJson => "torrentleech_json",
            Self::MilkieV1 => "milkie_v1",
        }
    }
}

/// Credential requirement classification per site adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthRequirement {
    ApiKey,
    TokenOrApiKey,
    Cookie,
    CookieOrApiKey,
    CookieOrToken,
}

/// Declarative HTTP authentication injection mode for a site adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    ApiKeyHeader,
    BearerOrApiKey,
    CookieOnly,
    ApiKeyOrCookie,
    BearerOrCookie,
}

/// Supported HTTP search methods declared per site.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SearchMethod {
    Get,
    Post,
}

impl SearchMethod {
    /// Returns the uppercase HTTP method token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// Specialized HTML parser variant for `nexusphp_html_specialized` sites.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HtmlParserVariant {
    HaidanGrouped,
    HdwingList,
    NexusphpTable,
}

/// Declarative query and payload parameter mappings loaded from `sites.v1.json`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryParamsConfig {
    pub keyword: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imdb: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmdb: Option<String>,
    pub page: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
    pub page_index_base: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_area_param: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_area_keyword: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_area_imdb: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub static_params: BTreeMap<String, String>,
}

/// Declarative endpoint paths, templates, and parser toggles loaded from `sites.v1.json`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointsConfig {
    pub search_method: SearchMethod,
    pub search_path: String,
    pub details_path_template: String,
    pub download_path_template: String,
    pub query_params: QueryParamsConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html_parser_variant: Option<HtmlParserVariant>,
    #[serde(default)]
    pub hybrid_json_fallback: bool,
}

/// Declarative credential slot and header binding configuration loaded from `sites.v1.json`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub slot: String,
    pub requirement: AuthRequirement,
    pub mode: AuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrf_header: Option<String>,
}

/// Declarative canonical media-type to site category/mode mapping.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CategoryMap {
    pub all: String,
    pub movie: String,
    pub tv: String,
    pub music: String,
}

impl CategoryMap {
    /// Returns the site-specific category or mode string for `media_type`.
    pub fn for_media_type(&self, media_type: MediaType) -> &str {
        match media_type {
            MediaType::All => &self.all,
            MediaType::Movie => &self.movie,
            MediaType::Tv => &self.tv,
            MediaType::Music => &self.music,
        }
    }
}

/// Declarative per-site pacing and `429` backoff defaults.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    pub min_interval_ms: u64,
    pub base_cooldown_secs: u64,
    pub max_cooldown_secs: u64,
}

/// Declarative validated metadata for each supported specialized PT site adapter,
/// loaded from `plugins/pt-api-adapters/sites.v1.json` (or validated runtime override).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteSpec {
    pub site_id: String,
    pub display_name: String,
    pub package_id: String,
    pub protocol_family: ProtocolFamily,
    pub api_base_url: String,
    pub web_base_url: String,
    pub alternate_domains: Vec<String>,
    pub api_host: String,
    pub web_host: String,
    pub allowed_hosts: Vec<String>,
    pub endpoints: EndpointsConfig,
    pub auth: AuthConfig,
    pub headers: BTreeMap<String, String>,
    pub category_map: CategoryMap,
    pub sort_map: BTreeMap<String, String>,
    pub rate_limit: RateLimitConfig,
}

impl SiteSpec {
    /// Converts a 1-based [`SearchQuery::page`] into the site's 0-based or 1-based page number.
    pub const fn page_number_for(&self, page: u32) -> u32 {
        if self.endpoints.query_params.page_index_base == 0 {
            page.saturating_sub(1)
        } else {
            page
        }
    }

    /// Looks up the site-specific category/mode mapping for `media_type`.
    pub fn category_for(&self, media_type: MediaType) -> &str {
        self.category_map.for_media_type(media_type)
    }

    /// Looks up a site-specific sort token by canonical sort key (e.g. `"default"`, `"seeders"`).
    pub fn sort_for(&self, key: &str) -> Option<&str> {
        self.sort_map.get(key).map(String::as_str)
    }
}

/// Unified client/adapter error taxonomy mapped deterministically to [`PluginErrorCode`].
#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("site '{0}' is not configured with required credentials")]
    NotConfigured(String),
    #[error("authentication failed for site '{0}': {1}")]
    AuthFailed(String, String),
    #[error("unknown or unsupported site adapter '{0}'")]
    NotFound(String),
    #[error("rate limited by upstream")]
    RateLimited { retry_after_secs: Option<u64> },
    #[error("upstream unavailable: {0}")]
    UpstreamUnavailable(String),
    #[error("invalid upstream response: {0}")]
    InvalidResponse(String),
    #[error("request timed out")]
    Timeout,
}

impl AdapterError {
    /// Maps this adapter error into the closed [`PluginErrorCode`] taxonomy.
    pub const fn to_error_code(&self) -> PluginErrorCode {
        match self {
            Self::InvalidInput(_) => PluginErrorCode::InvalidInput,
            Self::NotConfigured(_) => PluginErrorCode::NotConfigured,
            Self::AuthFailed(_, _) => PluginErrorCode::AuthFailed,
            Self::NotFound(_) => PluginErrorCode::NotFound,
            Self::RateLimited { .. } => PluginErrorCode::RateLimited,
            Self::UpstreamUnavailable(_) => PluginErrorCode::UpstreamUnavailable,
            Self::InvalidResponse(_) => PluginErrorCode::InvalidResponse,
            Self::Timeout => PluginErrorCode::Timeout,
        }
    }

    /// Returns `retry_after_secs` when the error is [`AdapterError::RateLimited`].
    pub const fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::RateLimited { retry_after_secs } => *retry_after_secs,
            _ => None,
        }
    }
}

impl From<TransportError> for AdapterError {
    fn from(err: TransportError) -> Self {
        match err {
            TransportError::HostNotAllowed(msg) | TransportError::SsrfBlocked(msg) => {
                Self::InvalidInput(msg)
            }
            TransportError::Io(io_err)
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                Self::Timeout
            }
            TransportError::InvalidHttp(msg) => Self::InvalidResponse(msg),
            other => Self::UpstreamUnavailable(other.to_string()),
        }
    }
}

/// Extracts and normalizes an `IMDb` identifier (`tt` + 7..=12 digits) from a bare ID or URL.
pub fn normalize_imdb_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    for start in 0..bytes.len() {
        if start + 9 <= bytes.len()
            && (bytes[start] == b't' || bytes[start] == b'T')
            && (bytes[start + 1] == b't' || bytes[start + 1] == b'T')
            && (start == 0 || !bytes[start - 1].is_ascii_alphanumeric())
        {
            let mut end = start + 2;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let digits = end - (start + 2);
            if (7..=12).contains(&digits) && (end == bytes.len() || !bytes[end].is_ascii_digit()) {
                return Some(format!("tt{}", &trimmed[start + 2..end]));
            }
        }
    }
    None
}

/// Extracts and normalizes a numeric TMDB identifier (`1..=12` ASCII digits) from a value or URL.
pub fn normalize_tmdb_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if (1..=12).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let stripped = trimmed.trim_start_matches('0');
        return if stripped.is_empty() {
            None
        } else {
            Some(stripped.to_owned())
        };
    }
    for marker in ["/movie/", "/tv/"] {
        if let Some(pos) = trimmed.find(marker) {
            let tail = &trimmed[pos + marker.len()..];
            let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
            if (1..=12).contains(&digits.len()) && digits.chars().any(|c| c != '0') {
                return Some(digits.trim_start_matches('0').to_owned());
            }
        }
    }
    None
}

/// Parses human-readable byte sizes such as `"12.5 GB"`, `"1,024 GB"`, `"1.25 TiB"`, `"850MB"`,
/// or raw integer bytes (`"1,073,741,824"`).
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn parse_human_size(raw: &str) -> u64 {
    let cleaned = raw.trim().replace(',', "").replace('\u{00a0}', " ");
    if let Ok(exact) = cleaned.trim().parse::<u64>() {
        return exact;
    }
    let mut num_end = 0usize;
    let mut saw_dot = false;
    for (idx, ch) in cleaned.char_indices() {
        if ch.is_ascii_digit() {
            num_end = idx + ch.len_utf8();
        } else if ch == '.' && !saw_dot {
            saw_dot = true;
            num_end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    if num_end == 0 {
        return 0;
    }
    let Ok(val) = cleaned[..num_end].parse::<f64>() else {
        return 0;
    };
    if !val.is_finite() || val.is_sign_negative() {
        return 0;
    }
    let unit = cleaned[num_end..].trim().to_ascii_uppercase();
    let mult: f64 = match unit.as_str() {
        "" | "B" | "BYTE" | "BYTES" => 1.0,
        "K" | "KB" | "KIB" => 1024.0,
        "M" | "MB" | "MIB" => 1024.0 * 1024.0,
        "G" | "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "T" | "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return 0,
    };
    (val * mult).round() as u64
}

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "passkey",
    "rsskey",
    "authkey",
    "torrent_pass",
    "apikey",
    "api_key",
    "api-key",
    "access_token",
    "auth_token",
    "csrf_token",
    "session",
    "sessionid",
    "exp",
    "token",
    "sign",
    "sig",
    "cookie",
    "secret",
    "password",
    "authorization",
];

fn is_safe_spa_hash_route(frag: &str) -> bool {
    frag.starts_with('/')
        && !frag.contains('?')
        && !frag.contains('#')
        && !frag.starts_with("//")
        && !frag.split('/').any(|seg| matches!(seg, "." | ".."))
        && frag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

/// Resolves and sanitizes a relative or absolute site URL against `allowed_hosts`.
///
/// Enforces `https://` on default port 443, zero userinfo, exact host allowlist membership,
/// preserves safe SPA hash routes (`/#/...` without query/traversal), and strips any sensitive
/// credential query parameters before returning.
pub fn sanitize_site_url<S: AsRef<str>>(
    raw: &str,
    default_host: &str,
    allowed_hosts: &[S],
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || raw.len() > 1024
        || raw.chars().any(char::is_control)
        || trimmed.contains('\\')
    {
        return None;
    }
    let base = Url::parse(&format!("https://{default_host}/")).ok()?;
    let parsed = base.join(trimmed).ok()?;

    if parsed.scheme() != "https" {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed.port().is_some_and(|p| p != 443) {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if !allowed_hosts
        .iter()
        .any(|allowed| allowed.as_ref().eq_ignore_ascii_case(&host))
    {
        return None;
    }

    let mut clean = parsed.clone();
    match parsed.fragment() {
        Some(frag) if is_safe_spa_hash_route(frag) => clean.set_fragment(Some(frag)),
        _ => clean.set_fragment(None),
    }
    if parsed.query().is_some() {
        let filtered: Vec<(String, String)> = parsed
            .query_pairs()
            .filter(|(k, _)| {
                let lower = k.trim().to_ascii_lowercase();
                !SENSITIVE_QUERY_KEYS.contains(&lower.as_str())
                    && !lower.contains(['%', '[', ']'])
                    && !lower.chars().any(char::is_control)
            })
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if filtered.is_empty() {
            clean.set_query(None);
        } else {
            let mut pairs = clean.query_pairs_mut();
            pairs.clear();
            for (k, v) in filtered {
                pairs.append_pair(&k, &v);
            }
        }
    }
    let out = clean.to_string();
    if out.len() <= 1024 { Some(out) } else { None }
}

/// Truncates a string to at most `max_chars` Unicode scalar values, trimming whitespace.
pub fn clamp_text(raw: &str, max_chars: usize) -> String {
    raw.trim().chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_human_size_handles_commas_and_nbsp() {
        assert_eq!(parse_human_size("1,024 GB"), 1_099_511_627_776);
        assert_eq!(parse_human_size("1,073,741,824"), 1_073_741_824);
        assert_eq!(parse_human_size("1,234.5 MiB"), 1_294_467_072);
        assert_eq!(parse_human_size("12.5\u{00a0}GB"), 13_421_772_800);
        assert_eq!(parse_human_size("850MB"), 891_289_600);
    }

    #[test]
    fn sanitize_site_url_preserves_safe_spa_hash_routes_and_strips_unsafe_fragments() {
        let hosts = &["api.yemapt.org", "www.yemapt.org"];
        assert_eq!(
            sanitize_site_url("/#/torrent/detail/505", "www.yemapt.org", hosts).as_deref(),
            Some("https://www.yemapt.org/#/torrent/detail/505")
        );
        // Query-like fragment is stripped.
        assert_eq!(
            sanitize_site_url(
                "/#/torrent/detail/505?passkey=secret",
                "www.yemapt.org",
                hosts
            )
            .as_deref(),
            Some("https://www.yemapt.org/")
        );
        // Traversal in fragment is stripped.
        assert_eq!(
            sanitize_site_url("/#/torrent/../admin", "www.yemapt.org", hosts).as_deref(),
            Some("https://www.yemapt.org/")
        );
        // Non-route anchor fragment is stripped.
        assert_eq!(
            sanitize_site_url("/details.php?id=1#seeders", "www.yemapt.org", hosts).as_deref(),
            Some("https://www.yemapt.org/details.php?id=1")
        );
    }
}

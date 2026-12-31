//! L2 protocol family adapters and L3 specialized site dispatch for all 15 supported PT trackers.

pub mod html_parser;
pub mod milkie_v1;
pub mod mteam_v2;
pub mod nexusphp_json;
pub mod tnode_json;
pub mod torrentleech_json;

use crate::credentials::SiteCredentials;
use crate::model::{
    AdapterError, AuthMode, MAX_SEARCH_RESULTS, ProtocolFamily, SearchQuery, SearchResponseData,
    SiteSpec, TorrentSearchResult, sanitize_site_url,
};
use crate::pacing::{SiteRateLimiterRegistry, parse_retry_after_header};
use crate::transport::{
    HttpHeaders, HttpResponse, HttpTransport, MAX_RESPONSE_BYTES, validate_site_egress_host,
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const QUERY_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Percent-encodes a query component safely.
pub fn encode_uri_component(raw: &str) -> String {
    utf8_percent_encode(raw, QUERY_ENCODE_SET).to_string()
}

/// Percent-encodes a single URL path segment safely, neutralizing `.` and `..` traversal segments.
pub fn encode_path_segment(raw: &str) -> String {
    match raw {
        "." => "%2E".to_owned(),
        ".." => "%2E%2E".to_owned(),
        other => encode_uri_component(other),
    }
}

fn looks_like_login_redirect(spec: &SiteSpec, location: &str) -> bool {
    // Only classify a trusted login route. No redirect is ever followed.
    let Some(clean) = sanitize_site_url(location, &spec.api_host, &spec.allowed_hosts) else {
        return false;
    };
    let Ok(url) = url::Url::parse(&clean) else {
        return false;
    };
    [url.path(), url.fragment().unwrap_or_default()]
        .into_iter()
        .any(|path| {
            percent_encoding::percent_decode_str(path)
                .decode_utf8()
                .is_ok_and(|decoded| {
                    decoded.split('/').any(|part| {
                        let stem = part.split('.').next().unwrap_or_default();
                        matches!(
                            stem.to_ascii_lowercase().as_str(),
                            "login" | "signin" | "sign-in" | "takelogin"
                        )
                    })
                })
        })
}

/// Renders a declarative relative path template (`{id}`, `{filename}`) using path-segment
/// encoding before `?` and query-component encoding after `?`.
pub fn render_path_template(template: &str, id: &str, filename: Option<&str>) -> String {
    let fname = filename.unwrap_or("release.torrent");
    if let Some((path_part, query_part)) = template.split_once('?') {
        let rendered_path = path_part
            .replace("{id}", &encode_path_segment(id))
            .replace("{filename}", &encode_path_segment(fname));
        let rendered_query = query_part
            .replace("{id}", &encode_uri_component(id))
            .replace("{filename}", &encode_uri_component(fname));
        format!("{rendered_path}?{rendered_query}")
    } else {
        template
            .replace("{id}", &encode_path_segment(id))
            .replace("{filename}", &encode_path_segment(fname))
    }
}

/// Shared execution context passed to every L2/L3 protocol adapter.
#[derive(Debug)]
pub struct AdapterContext<'a> {
    pub spec: &'a SiteSpec,
    pub transport: &'a dyn HttpTransport,
    pub rate_limiter: &'a SiteRateLimiterRegistry,
    pub creds: &'a SiteCredentials,
    pub min_interval: Duration,
    pub deadline: Instant,
}

impl AdapterContext<'_> {
    /// Builds outbound request headers from declarative `spec.headers` and `spec.auth` bindings
    /// using zeroizing header values from `self.creds`.
    ///
    /// # Errors
    /// Returns [`AdapterError::NotConfigured`] when required credential fields are absent.
    pub fn prepare_headers(&self) -> Result<HttpHeaders, AdapterError> {
        let mut headers = HttpHeaders::new();
        for (name, value) in &self.spec.headers {
            headers.insert(name.clone(), Zeroizing::new(value.clone()));
        }

        let auth = &self.spec.auth;
        match auth.mode {
            AuthMode::ApiKeyHeader => {
                let header_name = auth.api_key_header.as_deref().unwrap_or("x-api-key");
                let key = self
                    .creds
                    .token_or_api_key()
                    .ok_or_else(|| AdapterError::NotConfigured(self.spec.site_id.clone()))?;
                headers.insert(header_name.to_owned(), Zeroizing::new(key.to_owned()));
            }
            AuthMode::BearerOrApiKey => {
                let tok = self
                    .creds
                    .token_or_api_key()
                    .ok_or_else(|| AdapterError::NotConfigured(self.spec.site_id.clone()))?;
                headers.insert(
                    "Authorization".to_owned(),
                    Zeroizing::new(format!("Bearer {tok}")),
                );
                if let Some(key) = self.creds.api_key() {
                    let header_name = auth.api_key_header.as_deref().unwrap_or("x-api-key");
                    headers.insert(header_name.to_owned(), Zeroizing::new(key.to_owned()));
                }
            }
            AuthMode::CookieOnly => {
                let cookie = self
                    .creds
                    .cookie()
                    .ok_or_else(|| AdapterError::NotConfigured(self.spec.site_id.clone()))?;
                headers.insert("Cookie".to_owned(), Zeroizing::new(cookie.to_owned()));
            }
            AuthMode::ApiKeyOrCookie => {
                let header_name = auth.api_key_header.as_deref().unwrap_or("x-api-key");
                let mut attached = false;
                if let Some(key) = self.creds.token_or_api_key() {
                    headers.insert(header_name.to_owned(), Zeroizing::new(key.to_owned()));
                    attached = true;
                }
                if let Some(cookie) = self.creds.cookie() {
                    headers.insert("Cookie".to_owned(), Zeroizing::new(cookie.to_owned()));
                    attached = true;
                }
                if !attached {
                    return Err(AdapterError::NotConfigured(self.spec.site_id.clone()));
                }
            }
            AuthMode::BearerOrCookie => {
                let mut attached = false;
                if let Some(cookie) = self.creds.cookie() {
                    headers.insert("Cookie".to_owned(), Zeroizing::new(cookie.to_owned()));
                    attached = true;
                }
                if let Some(csrf_hdr) = auth.csrf_header.as_deref()
                    && let Some(csrf) = self.creds.csrf_token()
                {
                    headers.insert(csrf_hdr.to_owned(), Zeroizing::new(csrf.to_owned()));
                }
                if let Some(tok) = self.creds.token_or_api_key() {
                    headers.insert(
                        "Authorization".to_owned(),
                        Zeroizing::new(format!("Bearer {tok}")),
                    );
                    attached = true;
                }
                if !attached {
                    return Err(AdapterError::NotConfigured(self.spec.site_id.clone()));
                }
            }
        }
        Ok(headers)
    }

    /// Renders and sanitizes the site's canonical details URL from `endpoints.details_path_template`.
    pub fn render_details_url(&self, id: &str) -> Option<String> {
        if id.len() > 1024 || matches!(id, "." | "..") {
            return None;
        }
        let rel = render_path_template(&self.spec.endpoints.details_path_template, id, None);
        sanitize_site_url(&rel, &self.spec.web_host, &self.spec.allowed_hosts)
    }

    /// Renders and sanitizes the site's canonical download URL from `endpoints.download_path_template`.
    pub fn render_download_url(&self, id: &str, filename: Option<&str>) -> Option<String> {
        if id.len() > 1024
            || matches!(id, "." | "..")
            || filename.is_some_and(|s| s.len() > 1024 || matches!(s, "." | ".."))
        {
            return None;
        }
        let rel = render_path_template(&self.spec.endpoints.download_path_template, id, filename);
        sanitize_site_url(&rel, &self.spec.api_host, &self.spec.allowed_hosts)
    }

    /// Executes one rate-limited, allowlisted HTTPS request and maps HTTP `401`/`403`/`429`/`5xx`
    /// deterministically into [`AdapterError`].
    ///
    /// # Errors
    /// Propagates rate-limit cooldowns, timeouts, auth failures, or upstream availability errors.
    pub fn send_request(
        &self,
        method: &str,
        host: &str,
        path_and_query: &str,
        extra_headers: &HttpHeaders,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, AdapterError> {
        if !self.spec.api_host.eq_ignore_ascii_case(host) {
            return Err(AdapterError::InvalidInput(format!(
                "host '{host}' is not allowlisted for site '{}'",
                self.spec.site_id
            )));
        }
        validate_site_egress_host(&self.spec.site_id, host)?;

        self.rate_limiter
            .acquire_or_wait(&self.spec.site_id, self.min_interval, self.deadline)?;

        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(AdapterError::Timeout);
        }

        let mut headers: HttpHeaders = extra_headers.clone();
        if !headers
            .keys()
            .any(|key| key.eq_ignore_ascii_case("user-agent"))
        {
            headers.insert(
                "User-Agent".to_owned(),
                Zeroizing::new(self.creds.effective_user_agent().to_owned()),
            );
        }

        let resp = self.transport.request(
            method,
            host,
            path_and_query,
            &headers,
            body,
            remaining,
            MAX_RESPONSE_BYTES,
        )?;
        drop(headers);

        if resp.status == 429 || resp.status == 503 {
            let parsed_retry = resp
                .header("retry-after")
                .and_then(parse_retry_after_header);
            if resp.status == 429 || parsed_retry.is_some() {
                return Err(self.rate_limited(parsed_retry));
            }
            return Err(AdapterError::UpstreamUnavailable(format!(
                "upstream returned HTTP {}",
                resp.status
            )));
        }

        if matches!(resp.status, 401 | 403 | 419 | 440) {
            return Err(AdapterError::AuthFailed(
                self.spec.site_id.clone(),
                format!("upstream rejected credentials with HTTP {}", resp.status),
            ));
        }

        if matches!(resp.status, 301 | 302 | 303 | 307 | 308)
            && resp
                .header("location")
                .is_some_and(|loc| looks_like_login_redirect(self.spec, loc))
        {
            return Err(AdapterError::AuthFailed(
                self.spec.site_id.clone(),
                format!("session expired (HTTP {} redirect to login)", resp.status),
            ));
        }

        if resp.status >= 500 {
            return Err(AdapterError::UpstreamUnavailable(format!(
                "upstream returned HTTP {}",
                resp.status
            )));
        }

        if !(200..300).contains(&resp.status) {
            return Err(AdapterError::InvalidResponse(format!(
                "unexpected HTTP status {}",
                resp.status
            )));
        }

        if resp.body.len() > MAX_RESPONSE_BYTES {
            return Err(AdapterError::InvalidResponse(
                "response exceeds size limit".to_owned(),
            ));
        }
        if let Ok(body) = std::str::from_utf8(&resp.body)
            && body
                .trim_start_matches('\u{feff}')
                .trim_start()
                .starts_with('<')
            && html_parser::looks_like_login_gate(body)
        {
            return Err(AdapterError::AuthFailed(
                self.spec.site_id.clone(),
                "login required".to_owned(),
            ));
        }
        Ok(resp)
    }

    fn rate_limited(&self, retry_after: Option<u64>) -> AdapterError {
        let wait = self.rate_limiter.record_rate_limit_with_bounds(
            &self.spec.site_id,
            retry_after,
            self.spec.rate_limit.base_cooldown_secs,
            self.spec.rate_limit.max_cooldown_secs,
        );
        AdapterError::RateLimited {
            retry_after_secs: Some(wait),
        }
    }
}

/// Dispatches a validated [`SearchQuery`] to the appropriate L2/L3 protocol adapter.
///
/// # Errors
/// Returns [`AdapterError`] if credentials are missing, rate-limited, or parsing fails.
pub fn dispatch_search(
    ctx: &AdapterContext<'_>,
    query: &SearchQuery,
    prefer_freeleech: bool,
) -> Result<SearchResponseData, AdapterError> {
    let mut items = match ctx.spec.protocol_family {
        ProtocolFamily::MteamV2 => mteam_v2::search(ctx, query)?,
        ProtocolFamily::TnodeJson => tnode_json::search(ctx, query)?,
        ProtocolFamily::NexusphpJson => nexusphp_json::search(ctx, query)?,
        ProtocolFamily::NexusphpHtmlSpecialized => html_parser::search(ctx, query)?,
        ProtocolFamily::TorrentleechJson => torrentleech_json::search(ctx, query)?,
        ProtocolFamily::MilkieV1 => milkie_v1::search(ctx, query)?,
    };

    // HTTP success alone can still carry an authentication or throttling error.
    ctx.rate_limiter.record_success(&ctx.spec.site_id);
    for item in &mut items {
        item.clamp_fields();
    }
    items.retain(|item| !item.torrent_id.is_empty() && !item.title.is_empty());

    if items.len() > query.limit as usize {
        items.truncate(query.limit as usize);
    }

    if prefer_freeleech {
        sort_prefer_freeleech(&mut items);
    }

    let total = items.len();
    Ok(SearchResponseData {
        site_id: ctx.spec.site_id.clone(),
        protocol_family: ctx.spec.protocol_family.as_str().to_owned(),
        total,
        items,
    })
}

fn sort_prefer_freeleech(items: &mut [TorrentSearchResult]) {
    items.sort_by(|a, b| {
        a.download_percent
            .cmp(&b.download_percent)
            .then_with(|| b.upload_percent.cmp(&a.upload_percent))
            .then_with(|| b.seeders.cmp(&a.seeders))
    });
}

// A compact array of tiny objects can allocate many times its wire size in a
// JSON value tree. Count containers and entries before allocating that tree.
fn check_json_budget(raw: &[u8]) -> Result<(), AdapterError> {
    let mut quoted = false;
    let mut escaped = false;
    let mut tokens = 0;
    for &byte in raw {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'{' | b'[' | b',' | b':' if !quoted => {
                tokens += 1;
                if tokens > 65_536 {
                    return Err(AdapterError::InvalidResponse(
                        "JSON structure exceeds limit".to_owned(),
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_json(ctx: &AdapterContext<'_>, raw: &[u8]) -> Result<Value, AdapterError> {
    if raw.len() > MAX_RESPONSE_BYTES {
        return Err(AdapterError::InvalidResponse(
            "JSON body exceeds limit".to_owned(),
        ));
    }
    check_json_budget(raw)?;
    let root: Value = serde_json::from_slice(raw)
        .map_err(|_| AdapterError::InvalidResponse("malformed JSON response".to_owned()))?;
    let codes = [json_i64(&root, &["code"]), json_i64(&root, &["status"])];
    let message = ["code", "status", "message", "msg", "error"]
        .into_iter()
        .filter_map(|key| root.get(key)?.as_str())
        .map(|text| text.chars().take(256).collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
        .replace(['_', '-'], " ");
    if codes
        .iter()
        .any(|n| matches!(n, Some(401 | 403 | 419 | 440)))
        || [
            "unauthorized",
            "unauthenticated",
            "forbidden",
            "login required",
            "not logged in",
            "please log in",
            "please login",
            "session expired",
            "expired session",
            "cookie expired",
            "expired cookie",
            "invalid cookie",
            "invalid token",
            "token expired",
            "expired token",
            "invalid session",
            "auth failed",
            "authentication failed",
            "invalid api key",
        ]
        .iter()
        .any(|marker| message.contains(marker))
    {
        return Err(AdapterError::AuthFailed(
            ctx.spec.site_id.clone(),
            "upstream rejected credentials".to_owned(),
        ));
    }
    if codes.contains(&Some(429))
        || message.contains("rate limit")
        || message.contains("too many requests")
    {
        return Err(ctx.rate_limited(json_u64(&root, &["retry_after", "retryAfter"])));
    }
    if codes.iter().flatten().any(|n| (500..=599).contains(n)) {
        return Err(AdapterError::UpstreamUnavailable(
            "upstream API unavailable".to_owned(),
        ));
    }
    if codes.iter().flatten().any(|n| !matches!(n, 0 | 200))
        || root.get("success") == Some(&Value::Bool(false))
        || json_str(&root, &["error"]).is_some()
        || root.get("code").is_some_and(|value| {
            codes[0].is_none()
                && !value
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("success"))
        })
    {
        // Upstream diagnostics can contain request credentials. Never echo them.
        return Err(AdapterError::InvalidResponse(
            "upstream API rejected search".to_owned(),
        ));
    }
    Ok(root)
}

fn parse_rows(
    rows: &[Value],
    parse: impl FnMut(&Value) -> Option<TorrentSearchResult>,
) -> Result<Vec<TorrentSearchResult>, AdapterError> {
    let items: Vec<_> = rows
        .iter()
        .filter_map(parse)
        .take(MAX_SEARCH_RESULTS)
        .collect();
    if !rows.is_empty() && items.is_empty() {
        return Err(AdapterError::InvalidResponse(
            "no valid rows in nonempty listing".to_owned(),
        ));
    }
    Ok(items)
}

/// Extracts a string value from a JSON object by trying candidate keys in order.
pub fn json_str<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(val) = obj.get(*key)
            && let Some(s) = val.as_str()
        {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

/// Extracts a stringified ID (string or integer) from a JSON object.
pub fn json_id(obj: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = obj.get(*key) {
            if let Some(s) = val.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            } else if let Some(n) = val.as_u64() {
                return Some(n.to_string());
            } else if let Some(n) = val.as_i64()
                && n >= 0
            {
                return Some(n.to_string());
            }
        }
    }
    None
}

/// Extracts a signed `i64` from an integer or numeric string JSON field.
pub fn json_i64(obj: &Value, keys: &[&str]) -> Option<i64> {
    for key in keys {
        if let Some(val) = obj.get(*key) {
            if let Some(n) = val.as_i64() {
                return Some(n);
            }
            if let Some(s) = val.as_str()
                && let Ok(n) = s.trim().parse::<i64>()
            {
                return Some(n);
            }
        }
    }
    None
}

/// Extracts a non-negative `u64` from an integer or numeric string JSON field.
pub fn json_u64(obj: &Value, keys: &[&str]) -> Option<u64> {
    for key in keys {
        if let Some(val) = obj.get(*key) {
            if let Some(n) = val.as_u64() {
                return Some(n);
            }
            if let Some(s) = val.as_str()
                && let Ok(n) = s.trim().parse::<u64>()
            {
                return Some(n);
            }
        }
    }
    None
}

/// Extracts a non-negative `u32` from an integer or numeric string JSON field.
pub fn json_u32(obj: &Value, keys: &[&str]) -> u32 {
    json_u64(obj, keys)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0)
}

/// Extracts a floating-point number from a number or numeric string JSON field.
pub fn json_f64(obj: &Value, keys: &[&str]) -> Option<f64> {
    for key in keys {
        if let Some(val) = obj.get(*key) {
            if let Some(f) = val.as_f64().filter(|v| v.is_finite() && *v >= 0.0) {
                return Some(f);
            }
            if let Some(s) = val.as_str()
                && let Ok(f) = s.trim().parse::<f64>()
                && f.is_finite()
                && f >= 0.0
            {
                return Some(f);
            }
        }
    }
    None
}

/// Extracts a boolean from a JSON bool, integer (`> 0`), or truthy string.
pub fn json_bool(obj: &Value, keys: &[&str]) -> bool {
    for key in keys {
        if let Some(val) = obj.get(*key) {
            if let Some(b) = val.as_bool() {
                return b;
            }
            if let Some(n) = val.as_u64() {
                return n > 0;
            }
            if let Some(s) = val.as_str() {
                let lower = s.trim().to_ascii_lowercase();
                if matches!(lower.as_str(), "true" | "1" | "yes" | "y" | "hr" | "h&r") {
                    return true;
                }
            }
        }
    }
    false
}

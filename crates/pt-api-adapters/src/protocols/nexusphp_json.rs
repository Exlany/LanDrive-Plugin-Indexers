//! L2 `NexusPHP`-JSON / custom REST API protocol adapter.
//!
//! All volatile per-site endpoints, query parameter names, auth bindings, and URL templates are
//! supplied declaratively via [`crate::model::SiteSpec`] loaded from `sites.v1.json`.

use crate::model::{
    AdapterError, MediaType, PromoFactors, SearchQuery, TorrentSearchResult, clamp_text,
    normalize_imdb_id, normalize_tmdb_id, parse_human_size, sanitize_site_url,
};
use crate::protocols::{
    AdapterContext, encode_uri_component, json_bool, json_f64, json_id, json_str, json_u32,
    json_u64,
};
use serde_json::Value;
use std::fmt::Write as _;

/// Executes a `NexusPHP`-JSON / custom REST API search using the site's declarative spec.
///
/// # Errors
/// Returns [`AdapterError::NotConfigured`] if required credentials are missing from sealed state.
pub fn search(
    ctx: &AdapterContext<'_>,
    query: &SearchQuery,
) -> Result<Vec<TorrentSearchResult>, AdapterError> {
    let headers = ctx.prepare_headers()?;
    let qp = &ctx.spec.endpoints.query_params;

    let mut path = format!(
        "{}?{}={}",
        ctx.spec.endpoints.search_path,
        qp.page,
        ctx.spec.page_number_for(query.page)
    );
    if let Some(lim) = qp.limit.as_deref() {
        let _ = write!(path, "&{lim}={}", query.limit);
    }
    if let Some(imdb) = query.imdb_id.as_deref() {
        let key = qp.imdb.as_deref().unwrap_or(&qp.keyword);
        let _ = write!(path, "&{key}={}", encode_uri_component(imdb));
    } else if let Some(kw) = query.keyword.as_deref() {
        let _ = write!(path, "&{}={}", qp.keyword, encode_uri_component(kw));
    } else if let Some(tmdb) = query.tmdb_id.as_deref() {
        let key = qp.tmdb.as_deref().unwrap_or("tmdb");
        let _ = write!(path, "&{key}={}", encode_uri_component(tmdb));
    }
    if query.media_type != MediaType::All
        && let Some(cat_param) = qp.category.as_deref()
    {
        let cat_val = ctx.spec.category_for(query.media_type);
        if !cat_val.is_empty() {
            let _ = write!(path, "&{cat_param}={}", encode_uri_component(cat_val));
        }
    }
    for (k, v) in &qp.static_params {
        let _ = write!(path, "&{k}={}", encode_uri_component(v));
    }

    let resp = ctx.send_request(
        ctx.spec.endpoints.search_method.as_str(),
        &ctx.spec.api_host,
        &path,
        &headers,
        None,
    )?;
    parse_json_payload(ctx, &resp.body)
}

/// Parses a `NexusPHP`-JSON / UNIT3D / `FluxTorrent` JSON response into normalized results.
///
/// # Errors
/// Returns [`AdapterError::AuthFailed`] or [`AdapterError::InvalidResponse`] if JSON is malformed
/// or missing its result array.
pub fn parse_json_payload(
    ctx: &AdapterContext<'_>,
    raw_body: &[u8],
) -> Result<Vec<TorrentSearchResult>, AdapterError> {
    let root = super::parse_json(ctx, raw_body)?;
    let rows = extract_rows(&root).ok_or_else(|| {
        AdapterError::InvalidResponse(format!(
            "site '{}' json response missing torrent list",
            ctx.spec.site_id
        ))
    })?;

    super::parse_rows(rows, |row| parse_nexus_json_row(ctx, row))
}

fn parse_nexus_json_row(ctx: &AdapterContext<'_>, raw_row: &Value) -> Option<TorrentSearchResult> {
    let attrs = raw_row.get("attributes").filter(|v| v.is_object());
    let row = attrs.unwrap_or(raw_row);

    let id = json_id(raw_row, &["id", "tid"]).or_else(|| json_id(row, &["id", "tid"]))?;
    let raw_title = json_str(row, &["title", "name", "release_name"])?;

    let size_bytes = json_u64(row, &["size", "size_bytes", "fileSize", "file_size"])
        .or_else(|| json_str(row, &["size", "fileSize"]).map(parse_human_size))
        .unwrap_or(0);
    let seeders = json_u32(row, &["seeders", "seedNum", "seed_count"]);
    let leechers = json_u32(row, &["leechers", "leechNum", "leech_count"]);

    let promo = extract_promo(row);
    let hit_and_run = json_bool(
        row,
        &[
            "hit_and_run",
            "hr",
            "is_hr",
            "isHr",
            "hr_required",
            "hitAndRun",
        ],
    );

    let imdb_id = json_str(row, &["imdb_id", "imdbId", "imdb"]).and_then(normalize_imdb_id);
    let tmdb_id = json_id(row, &["tmdb_id", "tmdbId", "tmdb"])
        .as_deref()
        .and_then(normalize_tmdb_id);

    let details_url = json_str(row, &["details_url", "details_link", "detail_url"])
        .and_then(|u| sanitize_site_url(u, &ctx.spec.web_host, &ctx.spec.allowed_hosts))
        .or_else(|| ctx.render_details_url(&id));

    let download_url = json_str(
        row,
        &["download_url", "download_link", "download_path", "download"],
    )
    .and_then(|u| sanitize_site_url(u, &ctx.spec.api_host, &ctx.spec.allowed_hosts))
    .or_else(|| ctx.render_download_url(&id, None));

    Some(TorrentSearchResult {
        site_id: ctx.spec.site_id.clone(),
        torrent_id: clamp_text(&id, 128),
        title: clamp_text(raw_title, 512),
        subtitle: json_str(row, &["subtitle", "small_descr", "smallDescr", "sub_title"])
            .map(|s| clamp_text(s, 512)),
        size_bytes,
        seeders,
        leechers,
        download_percent: promo.download_percent,
        upload_percent: promo.upload_percent,
        download_factor: promo.download_factor(),
        upload_factor: promo.upload_factor(),
        hit_and_run,
        imdb_id,
        tmdb_id,
        download_url,
        details_url,
        published_at: json_str(row, &["created_at", "added", "upload_time", "createdAt"])
            .map(|s| clamp_text(s, 64)),
        category: json_id(row, &["category", "category_name", "type"]).map(|s| clamp_text(&s, 128)),
    })
}

fn extract_rows(root: &Value) -> Option<&Vec<Value>> {
    if let Some(arr) = root.as_array() {
        return Some(arr);
    }
    if let Some(data) = root.get("data") {
        if let Some(arr) = data.as_array() {
            return Some(arr);
        }
        for key in ["torrents", "items", "list", "data", "results"] {
            if let Some(arr) = data.get(key).and_then(Value::as_array) {
                return Some(arr);
            }
        }
    }
    for key in ["torrents", "items", "list", "results"] {
        if let Some(arr) = root.get(key).and_then(Value::as_array) {
            return Some(arr);
        }
    }
    None
}

fn extract_promo(row: &Value) -> PromoFactors {
    if let Some(sp) = json_u64(row, &["sp_state", "promotion_state"]) {
        return PromoFactors::from_nexusphp_sp_state(sp);
    }
    if let Some(dl) = json_f64(row, &["free_factor", "download_factor"]) {
        let ul = json_f64(row, &["upload_factor"]).unwrap_or(1.0);
        return PromoFactors::from_factors(dl, ul);
    }
    // UNIT3D-style `freeleech`: "100%" means 100% discount (0% download).
    if let Some(fl_str) = json_str(row, &["freeleech"]) {
        let trimmed = fl_str.trim().trim_end_matches('%');
        if let Ok(pct) = trimmed.parse::<u16>() {
            let dl = 100u16.saturating_sub(pct.min(100));
            let ul = if json_bool(row, &["double_upload", "doubleUpload"]) {
                200
            } else {
                100
            };
            return PromoFactors::from_percents(dl, ul);
        }
    }
    // NexusPHP-style `promotion` / `promoType` / `discount`: "30%" means 30% download.
    if let Some(label) = json_str(row, &["promotion", "promoType", "discount"]) {
        let mut p = PromoFactors::from_label(label);
        if json_bool(row, &["double_upload", "doubleUpload"]) && p.upload_percent < 200 {
            p.upload_percent = 200;
        }
        return p;
    }
    let free = json_bool(row, &["freeleech", "is_free", "free"]);
    let double_up = json_bool(row, &["double_upload", "doubleUpload", "is_2x"]);
    match (free, double_up) {
        (true, true) => PromoFactors::TWO_X_FREE,
        (true, false) => PromoFactors::FREE,
        (false, true) => PromoFactors::TWO_X,
        (false, false) => PromoFactors::NORMAL,
    }
}

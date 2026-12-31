//! L2/L3 M-Team v2 Token-JSON POST API protocol adapter.
//!
//! Volatile per-site hosts, endpoint paths, auth header names, category modes, and rate-limit
//! defaults are driven declaratively from `sites.v1.json`.

use crate::model::{
    AdapterError, PromoFactors, SearchQuery, TorrentSearchResult, clamp_text, normalize_imdb_id,
    normalize_tmdb_id, parse_human_size, sanitize_site_url,
};
use crate::protocols::{AdapterContext, json_bool, json_id, json_str, json_u32, json_u64};
use serde_json::{Map, Value, json};

/// Executes an M-Team v2 Token-JSON search using declarative endpoint and category mappings.
///
/// # Errors
/// Returns [`AdapterError::NotConfigured`] when credentials are absent from the sealed slot,
/// or propagates auth, rate-limit, and response validation errors.
pub fn search(
    ctx: &AdapterContext<'_>,
    query: &SearchQuery,
) -> Result<Vec<TorrentSearchResult>, AdapterError> {
    let headers = ctx.prepare_headers()?;
    let qp = &ctx.spec.endpoints.query_params;

    let mapped_mode = ctx.spec.category_for(query.media_type);
    let mode = if mapped_mode.is_empty() {
        "normal"
    } else {
        mapped_mode
    };

    let mut payload = Map::new();
    let mode_key = qp.category.as_deref().unwrap_or("mode");
    payload.insert(mode_key.to_owned(), json!(mode));
    payload.insert(qp.keyword.clone(), json!(query.primary_search_term()));
    payload.insert(qp.page.clone(), json!(ctx.spec.page_number_for(query.page)));
    if let Some(limit_key) = qp.limit.as_deref() {
        payload.insert(limit_key.to_owned(), json!(query.limit));
    }
    payload.insert("visible".to_owned(), json!(1));
    for (k, v) in &qp.static_params {
        payload.insert(k.clone(), json!(v));
    }

    let body = serde_json::to_vec(&Value::Object(payload))
        .map_err(|e| AdapterError::InvalidInput(format!("failed to encode request: {e}")))?;

    let resp = ctx.send_request(
        ctx.spec.endpoints.search_method.as_str(),
        &ctx.spec.api_host,
        &ctx.spec.endpoints.search_path,
        &headers,
        Some(&body),
    )?;
    parse_search_response(ctx, &resp.body)
}

/// Parses an M-Team v2 Token-JSON search payload into normalized [`TorrentSearchResult`] items.
///
/// # Errors
/// Returns [`AdapterError::AuthFailed`], [`AdapterError::RateLimited`], or [`AdapterError::InvalidResponse`].
pub fn parse_search_response(
    ctx: &AdapterContext<'_>,
    raw_body: &[u8],
) -> Result<Vec<TorrentSearchResult>, AdapterError> {
    let root = super::parse_json(ctx, raw_body)?;
    let rows = root
        .get("data")
        .and_then(|d| d.get("data").or_else(|| d.get("list")).or(Some(d)))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            AdapterError::InvalidResponse("mteam response missing data array".to_owned())
        })?;

    super::parse_rows(rows, |row| parse_mteam_row(ctx, row))
}

fn parse_mteam_row(ctx: &AdapterContext<'_>, row: &Value) -> Option<TorrentSearchResult> {
    let id = json_id(row, &["id"])?;
    let raw_title = json_str(row, &["name", "title"])?;
    let status = row.get("status").unwrap_or(&Value::Null);
    let seeders = json_u32(status, &["seeders"]).max(json_u32(row, &["seeders"]));
    let leechers = json_u32(status, &["leechers"]).max(json_u32(row, &["leechers"]));
    let size_bytes = json_u64(row, &["size"])
        .or_else(|| json_str(row, &["size"]).map(parse_human_size))
        .unwrap_or(0);

    let promo = json_str(status, &["discount"])
        .or_else(|| json_str(row, &["discount"]))
        .map_or(PromoFactors::NORMAL, PromoFactors::from_label);

    let label_hr = row
        .get("labelsNew")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.as_str().is_some_and(|s| {
                    let up = s.to_ascii_uppercase();
                    up == "H&R" || up == "HR" || up.contains("HIT")
                })
            })
        });
    let hit_and_run = label_hr
        || json_bool(status, &["hr", "hitAndRun", "hit_and_run"])
        || json_bool(row, &["hr", "hitAndRun", "hit_and_run"]);

    let imdb_id = json_str(row, &["imdb", "imdbId", "imdb_id"]).and_then(normalize_imdb_id);
    let tmdb_id = json_id(row, &["tmdb", "tmdbId", "tmdb_id"])
        .as_deref()
        .and_then(normalize_tmdb_id);

    let details_url = ctx.render_details_url(&id);
    let download_url = json_str(row, &["downloadUrl", "download_url"])
        .and_then(|u| sanitize_site_url(u, &ctx.spec.api_host, &ctx.spec.allowed_hosts))
        .or_else(|| ctx.render_download_url(&id, None));

    Some(TorrentSearchResult {
        site_id: ctx.spec.site_id.clone(),
        torrent_id: clamp_text(&id, 128),
        title: clamp_text(raw_title, 512),
        subtitle: json_str(row, &["smallDescr", "small_descr", "subtitle"])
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
        published_at: json_str(row, &["createdDate", "created_at"]).map(|s| clamp_text(s, 64)),
        category: json_id(row, &["category"]).map(|s| clamp_text(&s, 128)),
    })
}

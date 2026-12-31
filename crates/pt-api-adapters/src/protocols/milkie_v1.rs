//! L2/L3 Milkie REST API-Key JSON protocol adapter.
//!
//! Volatile per-site hosts, endpoint paths, auth header names, and query parameters are driven
//! declaratively from `sites.v1.json`.

use crate::model::{
    AdapterError, MediaType, PromoFactors, SearchQuery, TorrentSearchResult, clamp_text,
    normalize_imdb_id, normalize_tmdb_id, parse_human_size,
};
use crate::protocols::{
    AdapterContext, encode_uri_component, json_bool, json_id, json_str, json_u32, json_u64,
};
use serde_json::Value;
use std::fmt::Write as _;

/// Executes a Milkie v1 REST JSON search using declarative endpoint and auth config.
///
/// # Errors
/// Returns [`AdapterError::NotConfigured`] when `api_key` is absent from sealed state.
pub fn search(
    ctx: &AdapterContext<'_>,
    query: &SearchQuery,
) -> Result<Vec<TorrentSearchResult>, AdapterError> {
    let headers = ctx.prepare_headers()?;
    let qp = &ctx.spec.endpoints.query_params;

    let mut path = format!(
        "{}?{}={}",
        ctx.spec.endpoints.search_path,
        qp.keyword,
        encode_uri_component(query.primary_search_term())
    );
    if let Some(lim) = qp.limit.as_deref() {
        let _ = write!(path, "&{lim}={}", query.limit);
    }
    let _ = write!(
        path,
        "&{}={}",
        qp.page,
        ctx.spec.page_number_for(query.page)
    );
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
    parse_search_response(ctx, &resp.body)
}

/// Parses a Milkie `/api/v1/torrents` JSON payload into normalized [`TorrentSearchResult`] items.
///
/// # Errors
/// Returns [`AdapterError::InvalidResponse`] if JSON is malformed or missing `torrents`.
pub fn parse_search_response(
    ctx: &AdapterContext<'_>,
    raw_body: &[u8],
) -> Result<Vec<TorrentSearchResult>, AdapterError> {
    let root = super::parse_json(ctx, raw_body)?;
    let rows = root
        .get("torrents")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            AdapterError::InvalidResponse("milkie response missing torrents array".to_owned())
        })?;

    super::parse_rows(rows, |row| parse_row(ctx, row))
}

fn parse_row(ctx: &AdapterContext<'_>, row: &Value) -> Option<TorrentSearchResult> {
    let id = json_id(row, &["id"])?;
    let raw_title = json_str(row, &["releaseName", "name", "title"])?;
    let size_bytes = json_u64(row, &["size"])
        .or_else(|| json_str(row, &["size"]).map(parse_human_size))
        .unwrap_or(0);
    let seeders = json_u32(row, &["seeders"]);
    let leechers = json_u32(row, &["leechers"]);

    let free = json_bool(row, &["freeleech", "isFreeleech"]);
    let double_up = json_bool(row, &["doubleUpload", "double_upload"]);
    let promo = match (free, double_up) {
        (true, true) => PromoFactors::TWO_X_FREE,
        (true, false) => PromoFactors::FREE,
        (false, true) => PromoFactors::TWO_X,
        (false, false) => PromoFactors::NORMAL,
    };

    let hit_and_run = json_bool(row, &["hr", "hitAndRun", "hit_and_run"]);
    let imdb_id = json_str(row, &["imdbId", "imdb_id"]).and_then(normalize_imdb_id);
    let tmdb_id = json_id(row, &["tmdbId", "tmdb_id"])
        .as_deref()
        .and_then(normalize_tmdb_id);

    let details_url = ctx.render_details_url(&id);
    let download_url = ctx.render_download_url(&id, None);

    Some(TorrentSearchResult {
        site_id: ctx.spec.site_id.clone(),
        torrent_id: clamp_text(&id, 128),
        title: clamp_text(raw_title, 512),
        subtitle: None,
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
        published_at: json_str(row, &["createdAt", "created_at"]).map(|s| clamp_text(s, 64)),
        category: json_id(row, &["category"]).map(|s| clamp_text(&s, 128)),
    })
}

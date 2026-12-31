//! L2/L3 `TNode` JSON API protocol adapter.
//!
//! Volatile per-site hosts, endpoint paths, auth bindings, and parameter names are loaded
//! declaratively from `sites.v1.json`.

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

/// Executes a `TNode` JSON search using the site's declarative endpoint configuration.
///
/// # Errors
/// Returns [`AdapterError::NotConfigured`] when neither session cookie nor bearer token is configured.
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
    parse_search_response(ctx, &resp.body)
}

/// Parses a `TNode` JSON torrent listing response into normalized [`TorrentSearchResult`] items.
///
/// # Errors
/// Returns [`AdapterError::AuthFailed`] or [`AdapterError::InvalidResponse`] on malformed payloads.
pub fn parse_search_response(
    ctx: &AdapterContext<'_>,
    raw_body: &[u8],
) -> Result<Vec<TorrentSearchResult>, AdapterError> {
    let root = super::parse_json(ctx, raw_body)?;
    let rows = root
        .get("data")
        .and_then(|d| {
            d.get("torrents")
                .or_else(|| d.get("list"))
                .or_else(|| d.get("items"))
                .or(Some(d))
        })
        .and_then(Value::as_array)
        .ok_or_else(|| AdapterError::InvalidResponse("tnode missing torrents array".to_owned()))?;

    super::parse_rows(rows, |row| parse_row(ctx, row))
}

fn parse_row(ctx: &AdapterContext<'_>, row: &Value) -> Option<TorrentSearchResult> {
    let id = json_id(row, &["id", "tid"])?;
    let raw_title = json_str(row, &["title", "name"])?;
    let size_bytes = json_u64(row, &["size", "size_bytes"])
        .or_else(|| json_str(row, &["size"]).map(parse_human_size))
        .unwrap_or(0);
    let seeders = json_u32(row, &["seeders", "seeding"]);
    let leechers = json_u32(row, &["leechers", "leeching"]);

    let promo = parse_tnode_promo(row);
    let hit_and_run = json_bool(row, &["hr", "hit_and_run", "is_hr"])
        || json_u64(row, &["hr_time", "hr_days"]).is_some_and(|v| v > 0);

    let imdb_id = json_str(row, &["imdb_id", "imdb"]).and_then(normalize_imdb_id);
    let tmdb_id = json_id(row, &["tmdb_id", "tmdb"])
        .as_deref()
        .and_then(normalize_tmdb_id);

    let details_url = json_str(row, &["details_url", "detail_url"])
        .and_then(|u| sanitize_site_url(u, &ctx.spec.web_host, &ctx.spec.allowed_hosts))
        .or_else(|| ctx.render_details_url(&id));

    let download_url = json_str(row, &["download_url", "download"])
        .and_then(|u| sanitize_site_url(u, &ctx.spec.api_host, &ctx.spec.allowed_hosts))
        .or_else(|| ctx.render_download_url(&id, None));

    Some(TorrentSearchResult {
        site_id: ctx.spec.site_id.clone(),
        torrent_id: clamp_text(&id, 128),
        title: clamp_text(raw_title, 512),
        subtitle: json_str(row, &["subtitle", "small_descr"]).map(|s| clamp_text(s, 512)),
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
        published_at: json_str(row, &["upload_time", "created_at"]).map(|s| clamp_text(s, 64)),
        category: json_id(row, &["category", "category_name"]).map(|s| clamp_text(&s, 128)),
    })
}

fn parse_tnode_promo(row: &Value) -> PromoFactors {
    if let Some(promo_obj) = row.get("promotion").filter(|v| v.is_object()) {
        let dl = json_f64(promo_obj, &["download", "download_factor"]).unwrap_or(1.0);
        let ul = json_f64(promo_obj, &["upload", "upload_factor"]).unwrap_or(1.0);
        return PromoFactors::from_factors(dl, ul);
    }
    if let Some(dl) = json_f64(row, &["download_factor", "download_state"]) {
        let ul = json_f64(row, &["upload_factor", "upload_state"]).unwrap_or(1.0);
        return PromoFactors::from_factors(dl, ul);
    }
    if let Some(label) = json_str(row, &["promotion", "discount"]) {
        return PromoFactors::from_label(label);
    }
    PromoFactors::NORMAL
}

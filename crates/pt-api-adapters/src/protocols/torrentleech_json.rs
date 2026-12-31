//! L2/L3 `TorrentLeech` session-cookie JSON browse API protocol adapter.
//!
//! Volatile per-site hosts, endpoint paths, required headers, and URL templates are driven
//! declaratively from `sites.v1.json`.

use crate::model::{
    AdapterError, MediaType, PromoFactors, SearchQuery, TorrentSearchResult, clamp_text,
    normalize_imdb_id, normalize_tmdb_id, parse_human_size,
};
use crate::protocols::{
    AdapterContext, encode_path_segment, json_bool, json_f64, json_id, json_str, json_u32, json_u64,
};
use serde_json::Value;
use std::fmt::Write as _;

/// Executes a `TorrentLeech` session JSON browse query using declarative endpoint paths.
///
/// # Errors
/// Returns [`AdapterError::NotConfigured`] when session cookie is absent from sealed state.
pub fn search(
    ctx: &AdapterContext<'_>,
    query: &SearchQuery,
) -> Result<Vec<TorrentSearchResult>, AdapterError> {
    let headers = ctx.prepare_headers()?;
    let qp = &ctx.spec.endpoints.query_params;
    let base_path = ctx.spec.endpoints.search_path.trim_end_matches('/');

    let mut path = String::from(base_path);
    if query.media_type != MediaType::All
        && let Some(cat_seg) = qp.category.as_deref()
    {
        let cat_val = ctx.spec.category_for(query.media_type);
        if !cat_val.is_empty() {
            let _ = write!(path, "/{cat_seg}/{}", encode_path_segment(cat_val));
        }
    }
    if let Some(imdb) = query.imdb_id.as_deref() {
        let seg = qp.imdb.as_deref().unwrap_or("imdbID");
        let _ = write!(path, "/{seg}/{}", encode_path_segment(imdb));
    } else {
        let _ = write!(
            path,
            "/{}/{}",
            qp.keyword,
            encode_path_segment(query.primary_search_term())
        );
    }
    let _ = write!(
        path,
        "/{}/{}",
        qp.page,
        ctx.spec.page_number_for(query.page)
    );

    let resp = ctx.send_request(
        ctx.spec.endpoints.search_method.as_str(),
        &ctx.spec.api_host,
        &path,
        &headers,
        None,
    )?;
    parse_search_response(ctx, &resp.body)
}

/// Parses a `TorrentLeech` JSON browse response into normalized [`TorrentSearchResult`] items.
///
/// # Errors
/// Returns [`AdapterError::InvalidResponse`] if JSON is malformed or missing `torrentList`.
pub fn parse_search_response(
    ctx: &AdapterContext<'_>,
    raw_body: &[u8],
) -> Result<Vec<TorrentSearchResult>, AdapterError> {
    let root = super::parse_json(ctx, raw_body)?;
    let rows = root
        .get("torrentList")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            AdapterError::InvalidResponse("torrentleech response missing torrentList".to_owned())
        })?;

    super::parse_rows(rows, |row| parse_row(ctx, row))
}

fn parse_row(ctx: &AdapterContext<'_>, row: &Value) -> Option<TorrentSearchResult> {
    let fid = json_id(row, &["fid", "id"])?;
    let raw_title = json_str(row, &["name", "filename"])?;
    let filename = json_str(row, &["filename"]).unwrap_or("release.torrent");
    let size_bytes = json_u64(row, &["size"])
        .or_else(|| json_str(row, &["size"]).map(parse_human_size))
        .unwrap_or(0);
    let seeders = json_u32(row, &["seeders"]);
    let leechers = json_u32(row, &["leechers"]);

    let tags_upper: Vec<String> =
        row.get("tags")
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_ascii_uppercase)
                    .collect()
            });

    let promo = if json_bool(row, &["is_freeleech", "freeleech"])
        || tags_upper.iter().any(|t| t == "FREELEECH")
        || json_f64(row, &["download_multiplier"]).is_some_and(|m| m <= f64::EPSILON)
    {
        PromoFactors::FREE
    } else if let Some(dl_mult) = json_f64(row, &["download_multiplier"]) {
        PromoFactors::from_factors(dl_mult, 1.0)
    } else {
        PromoFactors::NORMAL
    };

    let hit_and_run = json_bool(row, &["hit_and_run", "hr"])
        || tags_upper
            .iter()
            .any(|t| t == "H&R" || t == "HR" || t == "HIT_AND_RUN");

    let imdb_id = json_str(row, &["imdbID", "imdb_id"]).and_then(normalize_imdb_id);
    let tmdb_id = json_id(row, &["tmdbID", "tmdb_id"])
        .as_deref()
        .and_then(normalize_tmdb_id);

    let details_url = ctx.render_details_url(&fid);
    let download_url = ctx.render_download_url(&fid, Some(filename));

    Some(TorrentSearchResult {
        site_id: ctx.spec.site_id.clone(),
        torrent_id: clamp_text(&fid, 128),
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
        published_at: json_str(row, &["addedTimestamp", "added"]).map(|s| clamp_text(s, 64)),
        category: json_id(row, &["categoryID", "category"]).map(|s| clamp_text(&s, 128)),
    })
}

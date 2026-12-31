//! Clean-room bounded HTML parser and L3 specialized `NexusPHP` HTML/hybrid protocol adapter.
//!
//! All volatile per-site hosts, endpoint paths, parser variants, and auth bindings are driven
//! declaratively from `sites.v1.json`.

use crate::model::{
    AdapterError, HtmlParserVariant, MAX_SEARCH_RESULTS, MediaType, PromoFactors, SearchQuery,
    TorrentSearchResult, clamp_text, normalize_imdb_id, normalize_tmdb_id, parse_human_size,
    sanitize_site_url,
};
use crate::protocols::{AdapterContext, encode_uri_component, nexusphp_json};
use std::fmt::Write as _;

/// Executes a specialized `NexusPHP` HTML (or hybrid JSON/HTML) search using declarative endpoints.
///
/// # Errors
/// Returns [`AdapterError::NotConfigured`] if required credentials are absent.
pub fn search(
    ctx: &AdapterContext<'_>,
    query: &SearchQuery,
) -> Result<Vec<TorrentSearchResult>, AdapterError> {
    let headers = ctx.prepare_headers()?;
    let qp = &ctx.spec.endpoints.query_params;
    let page_num = ctx.spec.page_number_for(query.page);

    let (term_key, term_val, area_val) = if let Some(imdb) = query.imdb_id.as_deref() {
        (
            qp.imdb.as_deref().unwrap_or(&qp.keyword),
            imdb,
            qp.search_area_imdb.as_deref(),
        )
    } else {
        (
            qp.keyword.as_str(),
            query.primary_search_term(),
            qp.search_area_keyword.as_deref(),
        )
    };

    let mut path = format!(
        "{}?{term_key}={}",
        ctx.spec.endpoints.search_path,
        encode_uri_component(term_val)
    );
    if let (Some(area_key), Some(area)) = (qp.search_area_param.as_deref(), area_val) {
        let _ = write!(path, "&{area_key}={}", encode_uri_component(area));
    }
    for (k, v) in &qp.static_params {
        let _ = write!(path, "&{k}={}", encode_uri_component(v));
    }
    if query.media_type != MediaType::All
        && let Some(cat_param) = qp.category.as_deref()
    {
        let cat_val = ctx.spec.category_for(query.media_type);
        if !cat_val.is_empty() {
            let _ = write!(path, "&{cat_param}={}", encode_uri_component(cat_val));
        }
    }
    let _ = write!(path, "&{}={page_num}", qp.page);

    let resp = ctx.send_request(
        ctx.spec.endpoints.search_method.as_str(),
        &ctx.spec.api_host,
        &path,
        &headers,
        None,
    )?;

    let html = std::str::from_utf8(&resp.body)
        .map_err(|_| AdapterError::InvalidResponse("invalid UTF-8 listing".to_owned()))?;
    let html = html.trim_start_matches('\u{feff}').trim_start();
    if html.starts_with(['{', '[']) {
        if ctx.spec.endpoints.hybrid_json_fallback {
            return nexusphp_json::parse_json_payload(ctx, html.as_bytes());
        }
        // A session error may be JSON even at an HTML-only endpoint.
        super::parse_json(ctx, html.as_bytes())?;
        return Err(AdapterError::InvalidResponse(
            "expected an HTML listing".to_owned(),
        ));
    }
    let items = match ctx.spec.endpoints.html_parser_variant {
        Some(HtmlParserVariant::HaidanGrouped) => parse_haidan_grouped_html(ctx, html),
        Some(HtmlParserVariant::HdwingList) => parse_hdwing_html(ctx, html),
        Some(HtmlParserVariant::NexusphpTable) => parse_nexusphp_table_html(ctx, html),
        None => return Err(AdapterError::NotFound(ctx.spec.site_id.clone())),
    };
    if items.is_empty() && !is_empty_listing(html) {
        return Err(AdapterError::InvalidResponse(
            "unrecognized HTML listing".to_owned(),
        ));
    }
    Ok(items)
}

fn is_empty_listing(html: &str) -> bool {
    !html.contains("details.php?id=")
        && !html.contains("torrent_item")
        && ["torrents", "torrent_list", "torrent_group"]
            .iter()
            .any(|class| !find_block_spans_by_class(html, class).is_empty())
}

pub(super) fn looks_like_login_gate(html: &str) -> bool {
    iter_open_tags(html).any(|tag| {
        let name = open_tag_name(tag).unwrap_or_default();
        (name.eq_ignore_ascii_case("input")
            && ["type", "name"].iter().any(|field| {
                extract_attr(tag, field).is_some_and(|value| value.eq_ignore_ascii_case("password"))
            }))
            || (name.eq_ignore_ascii_case("form")
                && extract_attr(tag, "action").is_some_and(|action| {
                    let path = action.split(['?', '#']).next().unwrap_or_default();
                    matches!(
                        path.rsplit('/')
                            .next()
                            .unwrap_or_default()
                            .to_ascii_lowercase()
                            .as_str(),
                        "login" | "login.php" | "signin" | "sign-in" | "takelogin.php"
                    )
                }))
    })
}

/// Parses `HaiDan`'s L3 grouped-torrent HTML where parent `<div class="torrent_group">` containers
/// carry shared movie/series metadata (`group_title`, `IMDb`/`TMDB` IDs) inherited by child
/// `<div class="torrent_item">` release rows.
pub fn parse_haidan_grouped_html(ctx: &AdapterContext<'_>, html: &str) -> Vec<TorrentSearchResult> {
    let mut out = Vec::new();
    for group_block in split_blocks_by_class(html, "torrent_group") {
        let item_spans = find_block_spans_by_class(group_block, "torrent_item");
        let header_end = item_spans
            .first()
            .map_or(group_block.len(), |&(start, _)| start);
        let group_header = &group_block[..header_end];

        let group_title = extract_first_tag_text(group_header, "span", "video_name_str")
            .or_else(|| extract_first_tag_text(group_header, "div", "group_title"))
            .map_or_else(String::new, |s| clamp_text(&s, 512));
        let parent_imdb = extract_imdb_from_html(group_header);
        let inherited_moviedb = extract_tmdb_from_html(group_header);

        for (start, end) in item_spans {
            if out.len() == MAX_SEARCH_RESULTS {
                return out;
            }
            let item = &group_block[start..end];
            let Some(id) = extract_torrent_id(item) else {
                continue;
            };
            let raw_title = extract_first_tag_text(item, "a", "torrent_name")
                .or_else(|| extract_first_anchor_with_href_containing(item, "details.php"))
                .or_else(|| {
                    if group_title.is_empty() {
                        None
                    } else {
                        Some(group_title.clone())
                    }
                });
            let Some(title_text) = raw_title else {
                continue;
            };

            let subtitle = extract_first_tag_text(item, "div", "torrent_subtitle")
                .or_else(|| extract_first_tag_text(item, "span", "subtitle"))
                .or_else(|| {
                    if !group_title.is_empty() && group_title != title_text {
                        Some(group_title.clone())
                    } else {
                        None
                    }
                });

            let size_bytes = extract_first_tag_text(item, "div", "video_size")
                .or_else(|| extract_first_tag_text(item, "span", "size"))
                .map_or(0, |s| parse_human_size(&s));
            let seeders = extract_first_tag_text(item, "div", "seeder_col")
                .or_else(|| extract_first_tag_text(item, "span", "seeders"))
                .and_then(|s| parse_first_u32(&s))
                .unwrap_or(0);
            let leechers = extract_first_tag_text(item, "div", "leecher_col")
                .or_else(|| extract_first_tag_text(item, "span", "leechers"))
                .and_then(|s| parse_first_u32(&s))
                .unwrap_or(0);

            let promo = detect_html_promo(item);
            let hit_and_run = detect_html_hr(item);
            let imdb_id = extract_imdb_from_html(item).or_else(|| parent_imdb.clone());
            let tmdb_id = extract_tmdb_from_html(item).or_else(|| inherited_moviedb.clone());

            let details_url = ctx.render_details_url(&id);
            let download_url = extract_href_containing(item, "download.php")
                .and_then(|u| sanitize_site_url(&u, &ctx.spec.api_host, &ctx.spec.allowed_hosts))
                .or_else(|| ctx.render_download_url(&id, None));

            out.push(TorrentSearchResult {
                site_id: ctx.spec.site_id.clone(),
                torrent_id: clamp_text(&id, 128),
                title: clamp_text(&title_text, 512),
                subtitle: subtitle.map(|s| clamp_text(&s, 512)),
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
                published_at: None,
                category: None,
            });
        }
    }
    out
}

/// Parses `HDWing` / `HDChina` custom `torrent_list` HTML rows (`h3` title + `h4` subtitle + `t_size`).
pub fn parse_hdwing_html(ctx: &AdapterContext<'_>, html: &str) -> Vec<TorrentSearchResult> {
    let scope = extract_table_by_class(html, &["torrent_list", "torrents"]).unwrap_or(html);
    let mut out = Vec::new();
    for row in split_table_rows(scope) {
        if out.len() == MAX_SEARCH_RESULTS {
            break;
        }
        if !row.contains("details.php") && !row.contains("download.php") {
            continue;
        }
        let Some(id) = extract_torrent_id(row) else {
            continue;
        };
        let Some(title) = extract_tag_inner_text(row, "h3")
            .or_else(|| extract_first_anchor_with_href_containing(row, "details.php"))
        else {
            continue;
        };
        let subtitle = extract_tag_inner_text(row, "h4");

        let size_bytes =
            extract_first_tag_text(row, "td", "t_size").map_or(0, |s| parse_human_size(&s));
        let seeders = extract_first_tag_text(row, "td", "t_torrents")
            .or_else(|| extract_first_tag_text(row, "td", "t_seeders"))
            .and_then(|s| parse_first_u32(&s))
            .unwrap_or(0);
        let leechers = extract_first_tag_text(row, "td", "t_leech")
            .or_else(|| extract_first_tag_text(row, "td", "t_leechers"))
            .and_then(|s| parse_first_u32(&s))
            .unwrap_or(0);

        let promo = detect_html_promo(row);
        let hit_and_run = detect_html_hr(row);
        let imdb_id = extract_imdb_from_html(row);
        let tmdb_id = extract_tmdb_from_html(row);

        let details_url = ctx.render_details_url(&id);
        let download_url = extract_href_containing(row, "download.php")
            .and_then(|u| sanitize_site_url(&u, &ctx.spec.api_host, &ctx.spec.allowed_hosts))
            .or_else(|| ctx.render_download_url(&id, None));

        out.push(TorrentSearchResult {
            site_id: ctx.spec.site_id.clone(),
            torrent_id: clamp_text(&id, 128),
            title: clamp_text(&title, 512),
            subtitle: subtitle.map(|s| clamp_text(&s, 512)),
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
            published_at: None,
            category: None,
        });
    }
    out
}

/// Parses standard/extended `NexusPHP` HTML rows (including nested `<table class="torrentname">`)
/// for `hdarea` and `colapt`.
pub fn parse_nexusphp_table_html(ctx: &AdapterContext<'_>, html: &str) -> Vec<TorrentSearchResult> {
    let scope = extract_table_by_class(html, &["torrents", "torrent_list"]).unwrap_or(html);
    let mut out = Vec::new();
    for row in split_table_rows(scope) {
        if out.len() == MAX_SEARCH_RESULTS {
            break;
        }
        if !row.contains("details.php") {
            continue;
        }
        let Some(id) = extract_torrent_id(row) else {
            continue;
        };
        let Some(title) = extract_first_anchor_with_href_containing(row, "details.php") else {
            continue;
        };
        let subtitle = extract_first_tag_text(row, "span", "small_descr")
            .or_else(|| extract_first_tag_text(row, "div", "subtitle"))
            .or_else(|| extract_subtitle_after_br(row));

        let cells = extract_top_level_row_cells(row);
        let mut size_cell_idx: Option<usize> = None;
        let mut size_bytes = 0u64;
        for (idx, cell) in cells.iter().enumerate() {
            let up = cell.to_ascii_uppercase();
            if up.contains("GB")
                || up.contains("GIB")
                || up.contains("MB")
                || up.contains("MIB")
                || up.contains("TB")
                || up.contains("TIB")
                || up.contains("KB")
                || up.contains("KIB")
            {
                let parsed = parse_human_size(cell);
                if parsed > 0 {
                    size_bytes = parsed;
                    size_cell_idx = Some(idx);
                    break;
                }
            }
        }

        let (seeders, leechers) = extract_seed_leech_from_cells(row, &cells, size_cell_idx);
        let promo = detect_html_promo(row);
        let hit_and_run = detect_html_hr(row);
        let imdb_id = extract_imdb_from_html(row);
        let tmdb_id = extract_tmdb_from_html(row);

        let details_url = ctx.render_details_url(&id);
        let download_url = extract_href_containing(row, "download.php")
            .and_then(|u| sanitize_site_url(&u, &ctx.spec.api_host, &ctx.spec.allowed_hosts))
            .or_else(|| ctx.render_download_url(&id, None));

        out.push(TorrentSearchResult {
            site_id: ctx.spec.site_id.clone(),
            torrent_id: clamp_text(&id, 128),
            title: clamp_text(&title, 512),
            subtitle: subtitle.map(|s| clamp_text(&s, 512)),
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
            published_at: None,
            category: None,
        });
    }
    out
}

fn promo_rank(promo: PromoFactors) -> u8 {
    match (promo.download_percent, promo.upload_percent) {
        (0, 200) => 6,
        (50, 200) => 5,
        (0, 100) => 4,
        (30, 100) => 3,
        (50, 100) => 2,
        (100, 200) => 1,
        _ => 0,
    }
}

fn promo_from_class_token(token: &str) -> Option<PromoFactors> {
    match token.to_ascii_lowercase().as_str() {
        "pro_free2up" | "twoupfree" | "free2up" | "2xfree" | "tag-2xfree" => {
            Some(PromoFactors::TWO_X_FREE)
        }
        "pro_50pctdown2up" | "twouphalfdown" | "2xhalf" | "50pctdown2up" | "tag-2x50" => {
            Some(PromoFactors::TWO_X_HALF)
        }
        "pro_free" | "free" | "freeleech" | "tag-free" => Some(PromoFactors::FREE),
        "pro_30pctdown" | "thirtypercent" | "30pctdown" | "tag-30" => {
            Some(PromoFactors::THIRTY_PCT)
        }
        "pro_50pctdown" | "pro_50pct" | "halfdown" | "50pctdown" | "tag-50" => {
            Some(PromoFactors::HALF)
        }
        "pro_2up" | "twoup" | "double_upload" | "2xup" | "tag-2x" => Some(PromoFactors::TWO_X),
        _ => None,
    }
}

fn promo_from_img_label(raw: &str) -> Option<PromoFactors> {
    let norm = raw.trim().to_ascii_lowercase().replace(['-', ' '], "");
    match norm.as_str() {
        "2xfree" | "2xfreeleech" | "twoupfree" | "2x免费" => Some(PromoFactors::TWO_X_FREE),
        "2x50%" | "2xhalf" | "twouphalfdown" => Some(PromoFactors::TWO_X_HALF),
        "free" | "freeleech" | "免费" => Some(PromoFactors::FREE),
        "30%" | "thirtypercent" => Some(PromoFactors::THIRTY_PCT),
        "50%" | "half" | "halfdown" => Some(PromoFactors::HALF),
        "2x" | "2xup" | "twoup" | "doubleupload" => Some(PromoFactors::TWO_X),
        _ => None,
    }
}

/// Detects promotion factors strictly from HTML tag classes and `<img>` icon attributes,
/// never from torrent title/subtitle text content.
fn detect_html_promo(snippet: &str) -> PromoFactors {
    let mut best = PromoFactors::NORMAL;
    for open_tag in iter_open_tags(snippet) {
        let Some(tag_name) = open_tag_name(open_tag) else {
            continue;
        };
        // Skip anchor tags so torrent titles in `<a title="...">` never trigger promo detection.
        if tag_name.eq_ignore_ascii_case("a") {
            continue;
        }
        if let Some(class_val) = extract_attr(open_tag, "class") {
            for tok in class_val.split_whitespace() {
                if let Some(cand) = promo_from_class_token(tok)
                    && promo_rank(cand) > promo_rank(best)
                {
                    best = cand;
                }
            }
        }
        if tag_name.eq_ignore_ascii_case("img") {
            for attr in ["alt", "title"] {
                if let Some(val) = extract_attr(open_tag, attr)
                    && let Some(cand) = promo_from_img_label(&val)
                    && promo_rank(cand) > promo_rank(best)
                {
                    best = cand;
                }
            }
        }
    }
    best
}

fn detect_html_hr(snippet: &str) -> bool {
    for open_tag in iter_open_tags(snippet) {
        let Some(tag_name) = open_tag_name(open_tag) else {
            continue;
        };
        if tag_name.eq_ignore_ascii_case("a") {
            continue;
        }
        if let Some(class_val) = extract_attr(open_tag, "class")
            && class_val.split_whitespace().any(|tok| {
                matches!(
                    tok.to_ascii_lowercase().as_str(),
                    "hitandrun" | "hit_and_run" | "act_hr" | "hr" | "tag-hr"
                )
            })
        {
            return true;
        }
        if tag_name.eq_ignore_ascii_case("img") {
            for attr in ["alt", "title"] {
                if let Some(val) = extract_attr(open_tag, attr) {
                    let norm = val.trim().to_ascii_lowercase();
                    if norm == "h&r" || norm == "hr" || norm == "hit and run" || norm == "hitandrun"
                    {
                        return true;
                    }
                }
            }
        }
    }
    let lower = snippet.to_ascii_lowercase();
    lower.contains(">h&amp;r<") || lower.contains(">h&r<")
}

fn extract_torrent_id(snippet: &str) -> Option<String> {
    for marker in ["details.php?id=", "download.php?id=", "data-torrent-id=\""] {
        if let Some(pos) = snippet.find(marker) {
            let tail = &snippet[pos + marker.len()..];
            let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
            if !digits.is_empty() {
                return Some(digits);
            }
        }
    }
    None
}

fn extract_imdb_from_html(snippet: &str) -> Option<String> {
    normalize_imdb_id(snippet)
}

fn extract_tmdb_from_html(snippet: &str) -> Option<String> {
    normalize_tmdb_id(snippet)
}

fn is_tag_boundary(bytes: &[u8], idx: usize) -> bool {
    bytes
        .get(idx)
        .is_none_or(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/')
}

fn find_tag_close_gt(html: &str, open_start: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = open_start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn open_tag_name(open_tag: &str) -> Option<&str> {
    let inner = open_tag.strip_prefix('<')?;
    if inner.starts_with('/') || inner.starts_with('!') || inner.starts_with('?') {
        return None;
    }
    let end = inner
        .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        .unwrap_or(inner.len());
    if end == 0 { None } else { Some(&inner[..end]) }
}

fn iter_open_tags(snippet: &str) -> impl Iterator<Item = &str> {
    let mut cursor = 0;
    std::iter::from_fn(move || {
        loop {
            let start = cursor + snippet[cursor..].find('<')?;
            if let Some(comment) = snippet[start..].strip_prefix("<!--") {
                cursor = start + 4 + comment.find("-->")? + 3;
                continue;
            }
            let gt = find_tag_close_gt(snippet, start)?;
            cursor = gt + 1;
            let tag = &snippet[start..cursor];
            if open_tag_name(tag).is_some() {
                return Some(tag);
            }
        }
    })
}

fn has_class_token(class_val: &str, expected: &str) -> bool {
    class_val
        .split_whitespace()
        .any(|tok| tok.eq_ignore_ascii_case(expected))
}

/// Finds the full `<table ...>...</table>` slice matching any of `class_tokens` using depth tracking.
fn extract_table_by_class<'a>(html: &'a str, class_tokens: &[&str]) -> Option<&'a str> {
    let lower = html.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("<table") {
        let start = cursor + rel;
        if !is_tag_boundary(lower_bytes, start + 6) {
            cursor = start + 6;
            continue;
        }
        let Some(gt) = find_tag_close_gt(html, start) else {
            break;
        };
        let open_tag = &html[start..=gt];
        let matched = extract_attr(open_tag, "class")
            .is_some_and(|cls| class_tokens.iter().any(|tok| has_class_token(&cls, tok)));
        if matched {
            let end = find_matching_close_tag(html, &lower, "table", gt + 1)
                .map_or(html.len(), |(_, after_close)| after_close);
            return Some(&html[start..end]);
        }
        cursor = gt + 1;
    }
    None
}

/// Finds the matching closing tag for `tag` starting at `after_open`, returning
/// `(close_start, after_close)` where `close_start` is the byte offset of `</tag`
/// and `after_close` is the byte offset immediately after its closing `>`.
fn find_matching_close_tag(
    html: &str,
    lower: &str,
    tag: &str,
    after_open: usize,
) -> Option<(usize, usize)> {
    let open_pat = format!("<{tag}");
    let close_pat = format!("</{tag}");
    let mut depth = 1usize;
    let mut pos = after_open;
    // Walk tags once. Looking ahead for both the next open and the next
    // close at each level rescans deeply nested or incomplete documents.
    while let Some(rel) = lower[pos..].find('<') {
        let start = pos + rel;
        let tail = &lower[start..];
        if let Some(comment) = tail.strip_prefix("<!--") {
            pos = start + 4 + comment.find("-->")? + 3;
            continue;
        }
        let gt = find_tag_close_gt(html, start)?;
        pos = gt + 1;
        if tail.starts_with(&close_pat) && is_tag_boundary(tail.as_bytes(), close_pat.len()) {
            depth -= 1;
            if depth == 0 {
                return Some((start, pos));
            }
        } else if tail.starts_with(&open_pat)
            && is_tag_boundary(tail.as_bytes(), open_pat.len())
            && !html[start..gt].trim_end().ends_with('/')
        {
            depth += 1;
        }
    }
    None
}

/// Extracts top-level `<tr>...</tr>` rows using tag-depth tracking so nested
/// `<table class="torrentname"><tr>...</tr></table>` blocks stay intact inside their parent row.
fn split_table_rows(html: &str) -> Vec<&str> {
    let mut rows = Vec::new();
    let lower = html.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("<tr") {
        let start = cursor + rel;
        if !is_tag_boundary(lower_bytes, start + 3) {
            cursor = start + 3;
            continue;
        }
        let Some(gt) = find_tag_close_gt(html, start) else {
            break;
        };
        if let Some((_, after_close)) = find_matching_close_tag(html, &lower, "tr", gt + 1) {
            rows.push(&html[start..after_close]);
            cursor = after_close;
        } else {
            break;
        }
    }
    rows
}

fn find_block_spans_by_class(html: &str, class_token: &str) -> Vec<(usize, usize)> {
    let lower = html.to_ascii_lowercase();
    let mut spans = Vec::new();
    let mut cursor = 0;
    while cursor < html.len() {
        let Some(rel) = html[cursor..].find('<') else {
            break;
        };
        let start = cursor + rel;
        if html[start..].starts_with("<!--") {
            if let Some(end_rel) = html[start + 4..].find("-->") {
                cursor = start + 4 + end_rel + 3;
                continue;
            }
            break;
        }
        let Some(gt) = find_tag_close_gt(html, start) else {
            break;
        };
        let open_tag = &html[start..=gt];
        if let Some(tag_name) = open_tag_name(open_tag)
            && extract_attr(open_tag, "class").is_some_and(|cls| has_class_token(&cls, class_token))
        {
            let tag_lower = tag_name.to_ascii_lowercase();
            let Some((_, end)) = find_matching_close_tag(html, &lower, &tag_lower, gt + 1) else {
                break;
            };
            spans.push((start, end));
            cursor = end;
            continue;
        }
        cursor = gt + 1;
    }
    spans
}

fn split_blocks_by_class<'a>(html: &'a str, class_token: &str) -> Vec<&'a str> {
    find_block_spans_by_class(html, class_token)
        .into_iter()
        .map(|(start, end)| &html[start..end])
        .collect()
}

fn extract_first_tag_text(snippet: &str, tag: &str, class_token: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let lower = snippet.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(&open_prefix) {
        let start = cursor + rel;
        if !is_tag_boundary(lower_bytes, start + open_prefix.len()) {
            cursor = start + open_prefix.len();
            continue;
        }
        let Some(gt) = find_tag_close_gt(snippet, start) else {
            break;
        };
        let open_tag = &snippet[start..=gt];
        let matched =
            extract_attr(open_tag, "class").is_some_and(|cls| has_class_token(&cls, class_token));
        if matched {
            let (close_start, after_close) = find_matching_close_tag(snippet, &lower, tag, gt + 1)?;
            cursor = after_close;
            let inner = &snippet[gt + 1..close_start];
            let text = strip_tags_and_decode(inner);
            if !text.is_empty() {
                return Some(text);
            }
            continue;
        }
        cursor = gt + 1;
    }
    None
}

fn extract_tag_inner_text(snippet: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let lower = snippet.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(&open_prefix) {
        let start = cursor + rel;
        if !is_tag_boundary(lower_bytes, start + open_prefix.len()) {
            cursor = start + open_prefix.len();
            continue;
        }
        let gt = find_tag_close_gt(snippet, start)?;
        let body_start = gt + 1;
        let (close_start, after_close) = find_matching_close_tag(snippet, &lower, tag, body_start)?;
        let text = strip_tags_and_decode(&snippet[body_start..close_start]);
        if !text.is_empty() {
            return Some(text);
        }
        cursor = after_close;
    }
    None
}

fn extract_first_anchor_with_href_containing(snippet: &str, href_needle: &str) -> Option<String> {
    let lower = snippet.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("<a") {
        let start = cursor + rel;
        if !is_tag_boundary(lower_bytes, start + 2) {
            cursor = start + 2;
            continue;
        }
        let Some(gt) = find_tag_close_gt(snippet, start) else {
            break;
        };
        let open_tag = &snippet[start..=gt];
        if extract_attr(open_tag, "href").is_some_and(|h| h.contains(href_needle)) {
            if let Some(title_attr) = extract_attr(open_tag, "title")
                && !title_attr.is_empty()
            {
                return Some(decode_html_entities(&title_attr));
            }
            let end = gt + 1 + lower[gt + 1..].find("</a>")?;
            let text = strip_tags_and_decode(&snippet[gt + 1..end]);
            if !text.is_empty() {
                return Some(text);
            }
            cursor = end + 4;
            continue;
        }
        cursor = gt + 1;
    }
    None
}

fn extract_href_containing(snippet: &str, href_needle: &str) -> Option<String> {
    for open_tag in iter_open_tags(snippet) {
        if open_tag_name(open_tag).is_some_and(|name| name.eq_ignore_ascii_case("a"))
            && let Some(href) = extract_attr(open_tag, "href")
            && href.contains(href_needle)
        {
            return Some(decode_html_entities(&href));
        }
    }
    None
}

/// Tokenizes attributes of a single HTML opening tag (`<tag ...>`) and returns the exact value
/// of `attr_name` (case-insensitive, bounded attribute name — never matches substrings like
/// `data-title=` or text inside another attribute's quoted value).
fn extract_attr(tag: &str, attr_name: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    if bytes.first() != Some(&b'<') {
        return None;
    }
    let mut i = 1usize;
    // Skip tag name.
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/'
    {
        i += 1;
    }

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = &tag[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let v = &tag[val_start..i];
                if i < bytes.len() {
                    i += 1;
                }
                v.trim()
            } else {
                let val_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                tag[val_start..i].trim()
            }
        } else {
            ""
        };

        if name.eq_ignore_ascii_case(attr_name) {
            return Some(value.to_owned());
        }
    }
    None
}

fn extract_subtitle_after_br(row: &str) -> Option<String> {
    let lower = row.to_ascii_lowercase();
    let br_pos = lower.find("<br")?;
    let gt = find_tag_close_gt(row, br_pos)?;
    let start = gt + 1;
    let end = lower[start..].find("</td>").unwrap_or(row.len() - start);
    let text = strip_tags_and_decode(&row[start..start + end]);
    if text.is_empty() { None } else { Some(text) }
}

/// Extracts only direct child `<td>...</td>` text values of an outer `<tr>`, skipping cells
/// belonging to nested inner tables such as `<table class="torrentname">`.
fn extract_top_level_row_cells(row: &str) -> Vec<String> {
    let mut cells = Vec::new();
    let lower = row.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let start_pos = find_tag_close_gt(row, 0).map_or(0, |gt| gt + 1);
    let mut cursor = start_pos;
    while cursor < row.len() {
        let Some(rel) = lower[cursor..].find("<td") else {
            break;
        };
        let td_start = cursor + rel;
        if !is_tag_boundary(lower_bytes, td_start + 3) {
            cursor = td_start + 3;
            continue;
        }
        let Some(gt) = find_tag_close_gt(row, td_start) else {
            break;
        };
        let body_start = gt + 1;
        let Some((close_start, after_close)) =
            find_matching_close_tag(row, &lower, "td", body_start)
        else {
            break;
        };
        cells.push(strip_tags_and_decode(&row[body_start..close_start]));
        cursor = after_close;
    }
    cells
}

fn extract_anchor_count_for_href(row: &str, href_markers: &[&str]) -> Option<u32> {
    let lower = row.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find("<a") {
        let start = cursor + rel;
        if !is_tag_boundary(lower_bytes, start + 2) {
            cursor = start + 2;
            continue;
        }
        let Some(gt) = find_tag_close_gt(row, start) else {
            break;
        };
        let open_tag = &row[start..=gt];
        if let Some(href) = extract_attr(open_tag, "href") {
            let href_lower = href.to_ascii_lowercase();
            if href_markers.iter().any(|m| href_lower.contains(m)) {
                let end = gt + 1 + lower[gt + 1..].find("</a>")?;
                let inner = strip_tags_and_decode(&row[gt + 1..end]);
                if let Some(num) = parse_first_u32(&inner) {
                    return Some(num);
                }
                cursor = end + 4;
                continue;
            }
        }
        cursor = gt + 1;
    }
    None
}

fn parse_pure_u32_cell(cell: &str) -> Option<u32> {
    let trimmed = cell.trim().replace(',', "");
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        trimmed.parse::<u32>().ok()
    } else {
        None
    }
}

fn extract_seed_leech_from_cells(
    row: &str,
    cells: &[String],
    size_cell_idx: Option<usize>,
) -> (u32, u32) {
    if let (Some(s), Some(l)) = (
        extract_first_tag_text(row, "td", "seeders").and_then(|v| parse_first_u32(&v)),
        extract_first_tag_text(row, "td", "leechers").and_then(|v| parse_first_u32(&v)),
    ) {
        return (s, l);
    }

    let anchor_seeders = extract_anchor_count_for_href(row, &["#seeders", "seeders=1"]);
    let anchor_leechers = extract_anchor_count_for_href(row, &["#leechers", "leechers=1"]);
    if let (Some(s), Some(l)) = (anchor_seeders, anchor_leechers) {
        return (s, l);
    }

    // In standard NexusPHP tables, Seeders and Leechers appear strictly AFTER the Size column,
    // avoiding confusion with preceding Comments / Views numeric columns.
    if let Some(size_idx) = size_cell_idx {
        let after_size: Vec<u32> = cells
            .iter()
            .skip(size_idx + 1)
            .filter_map(|c| parse_pure_u32_cell(c))
            .collect();
        let s = anchor_seeders
            .or_else(|| after_size.first().copied())
            .unwrap_or(0);
        let l = anchor_leechers
            .or_else(|| after_size.get(1).copied())
            .unwrap_or(0);
        return (s, l);
    }

    let numeric: Vec<u32> = cells
        .iter()
        .filter_map(|c| parse_pure_u32_cell(c))
        .collect();
    let s = anchor_seeders
        .or_else(|| numeric.first().copied())
        .unwrap_or(0);
    let l = anchor_leechers
        .or_else(|| numeric.get(1).copied())
        .unwrap_or(0);
    (s, l)
}

fn parse_first_u32(raw: &str) -> Option<u32> {
    let digits: String = raw
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit() || *c == ',')
        .filter(char::is_ascii_digit)
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

fn strip_tags_and_decode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    let decoded = decode_html_entities(&out);
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn decode_html_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::SiteCredentials;
    use crate::pacing::SiteRateLimiterRegistry;
    use crate::registry::find_site_spec;
    use crate::transport::{HttpHeaders, HttpResponse, HttpTransport, TransportError};
    use std::time::{Duration, Instant};

    #[derive(Debug)]
    struct DummyTransport;
    impl HttpTransport for DummyTransport {
        fn request(
            &self,
            _method: &str,
            _host: &str,
            _path_and_query: &str,
            _headers: &HttpHeaders,
            _body: Option<&[u8]>,
            _timeout: Duration,
            _max_response_bytes: usize,
        ) -> Result<HttpResponse, TransportError> {
            Err(TransportError::InvalidHttp("unused".to_owned()))
        }
    }

    fn dummy_ctx<'a>(
        site_id: &str,
        transport: &'a DummyTransport,
        limiter: &'a SiteRateLimiterRegistry,
        creds: &'a SiteCredentials,
    ) -> AdapterContext<'a> {
        AdapterContext {
            spec: find_site_spec(site_id).unwrap(),
            transport,
            rate_limiter: limiter,
            creds,
            min_interval: Duration::ZERO,
            deadline: Instant::now() + Duration::from_secs(5),
        }
    }

    #[test]
    fn nested_nexusphp_torrentname_table_extracts_size_seeders_leechers_and_ignores_comments() {
        let html = r#"
        <table class="mainouter">
          <tr><td>
            <table class="torrents">
              <tr>
                <td class="colhead">Type</td>
                <td class="colhead">Name</td>
                <td class="colhead">Comments</td>
                <td class="colhead">Time</td>
                <td class="colhead">Size</td>
                <td class="colhead">Seeders</td>
                <td class="colhead">Leechers</td>
                <td class="colhead">Snatched</td>
              </tr>
              <tr>
                <td class="rowfollow">Movies</td>
                <td class="rowfollow">
                  <table class="torrentname">
                    <tr>
                      <td class="embedded">
                        <a data-title="Wrong.Data.Title" href="details.php?subtitle=bad&amp;id=9001" title="Real.Nested.Title.2025.2160p"><b>Short...</b></a>
                        <img class="pro_free2up" alt="2xFree" />
                        <br/>Nested Subtitle Text
                      </td>
                      <td class="embedded">
                        <a href="download.php?id=9001"><img class="download" alt="download" /></a>
                      </td>
                    </tr>
                  </table>
                </td>
                <td class="rowfollow">12</td>
                <td class="rowfollow">2026-01-15</td>
                <td class="rowfollow">1,024 GB</td>
                <td class="rowfollow"><b><a href="details.php?id=9001#seeders">63</a></b></td>
                <td class="rowfollow">4</td>
                <td class="rowfollow">250</td>
              </tr>
            </table>
          </td></tr>
        </table>
        "#;

        let transport = DummyTransport;
        let limiter = SiteRateLimiterRegistry::default();
        let creds = SiteCredentials::default();
        let ctx = dummy_ctx("hdarea", &transport, &limiter, &creds);
        let items = parse_nexusphp_table_html(&ctx, html);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].torrent_id, "9001");
        assert_eq!(items[0].title, "Real.Nested.Title.2025.2160p");
        assert_eq!(items[0].subtitle.as_deref(), Some("Nested Subtitle Text"));
        assert_eq!(items[0].size_bytes, 1_099_511_627_776);
        assert_eq!(items[0].seeders, 63);
        assert_eq!(items[0].leechers, 4);
        assert_eq!(items[0].download_percent, 0);
        assert_eq!(items[0].upload_percent, 200);
    }

    #[test]
    fn title_keywords_do_not_trigger_false_positive_promo_or_hr() {
        let html = r#"
        <table class="torrents">
          <tr>
            <td>
              <a href="details.php?id=9002" title="Freeleech.2xFree.HitAndRun.Documentary.2025.1080p">Freeleech 2xFree HitAndRun Documentary</a>
              <br/><span class="small_descr">About freeleech and hitandrun rules</span>
              <a href="download.php?id=9002">DL</a>
            </td>
            <td>5.0 GB</td>
            <td>19</td>
            <td>2</td>
          </tr>
        </table>
        "#;

        let transport = DummyTransport;
        let limiter = SiteRateLimiterRegistry::default();
        let creds = SiteCredentials::default();
        let ctx = dummy_ctx("hdarea", &transport, &limiter, &creds);
        let items = parse_nexusphp_table_html(&ctx, html);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].download_percent, 100);
        assert_eq!(items[0].upload_percent, 100);
        assert!(!items[0].hit_and_run);
    }

    #[test]
    fn haidan_multi_class_single_quotes_and_header_scoped_imdb() {
        let html = r#"
        <div class='row torrent_group active'>
          <span class="video_name_str">Parent Movie (2025)</span>
          <div class='torrent_item highlighted'>
            <a class="torrent_name" href="details.php?id=7001">Child.One.1080p</a>
            <a href="https://www.imdb.com/title/tt1111111/">Child1 IMDb</a>
            <div class="video_size">10 GB</div>
            <div class="seeder_col">10</div>
            <div class="leecher_col">1</div>
          </div>
          <div class="torrent_item">
            <a class="torrent_name" href="details.php?id=7002">Child.Two.1080p</a>
            <div class="video_size">8 GB</div>
            <div class="seeder_col">5</div>
            <div class="leecher_col">0</div>
          </div>
        </div>
        <footer><a href="https://www.imdb.com/title/tt9999999/">Footer IMDb</a></footer>
        "#;

        let transport = DummyTransport;
        let limiter = SiteRateLimiterRegistry::default();
        let creds = SiteCredentials::default();
        let ctx = dummy_ctx("haidan", &transport, &limiter, &creds);
        let items = parse_haidan_grouped_html(&ctx, html);
        assert_eq!(items.len(), 2);
        // Child 1 has its own IMDb ID; Child 2 MUST NOT inherit Child 1's or Footer's IMDb ID.
        assert_eq!(items[0].imdb_id.as_deref(), Some("tt1111111"));
        assert_eq!(items[1].imdb_id, None);
    }

    #[test]
    fn extract_attr_enforces_exact_attribute_boundaries() {
        let tag =
            r#"<a data-title="wrong" href="details.php?subtitle=nope&id=1" title="Exact.Title">"#;
        assert_eq!(extract_attr(tag, "title").as_deref(), Some("Exact.Title"));
        assert_eq!(extract_attr(tag, "data-title").as_deref(), Some("wrong"));
        assert_eq!(extract_attr(tag, "subtitle"), None);
    }

    #[test]
    fn malformed_multibyte_utf8_closing_tags_do_not_panic_or_leak_tag_bytes() {
        // Multi-byte UTF-8 inside malformed closing tags (e.g. `</td \u{4e2d}\u{4e2d}>`)
        // previously caused byte-offset subtraction to land mid-codepoint and panic.
        let html = concat!(
            r#"<table class="torrents"><tr>"#,
            r#"<td><a href="details.php?id=8080">Safe.Title.2026</a></td "#,
            "\u{4e2d}\u{4e2d}",
            r#"><td>4.5 GB</td   ><td>12</td "#,
            "\u{4e2d}\u{4e2d}",
            r#"><td>3</td></tr></table>"#
        );

        let transport = DummyTransport;
        let limiter = SiteRateLimiterRegistry::default();
        let creds = SiteCredentials::default();
        let ctx = dummy_ctx("hdarea", &transport, &limiter, &creds);
        let items = parse_nexusphp_table_html(&ctx, html);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].torrent_id, "8080");
        assert_eq!(items[0].title, "Safe.Title.2026");
        assert_eq!(items[0].size_bytes, 4_831_838_208);
        assert_eq!(items[0].seeders, 12);
        assert_eq!(items[0].leechers, 3);

        let span_snippet = concat!(
            r#"<span class="video_name_str">Clean.Span</span "#,
            "\u{4e2d}\u{4e2d}",
            r#">"#
        );
        assert_eq!(
            extract_first_tag_text(span_snippet, "span", "video_name_str").as_deref(),
            Some("Clean.Span")
        );

        let h3_snippet = concat!(r#"<h3>Clean.Heading</h3 "#, "\u{4e2d}\u{4e2d}", r#">"#);
        assert_eq!(
            extract_tag_inner_text(h3_snippet, "h3").as_deref(),
            Some("Clean.Heading")
        );
    }
}

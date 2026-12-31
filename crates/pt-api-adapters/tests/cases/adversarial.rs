//! Exercise the same host contract and fault matrix for every bundled site.
//! Only the network boundary is replaced. No DNS, sockets or production credentials.

use super::*;
use landrive_plugin_pt_api_adapters::model::{ProtocolFamily, SiteSpec};
use landrive_plugin_pt_api_adapters::rpc::contract::PluginResponse;
use landrive_plugin_pt_api_adapters::transport::{MAX_RESPONSE_BYTES, parse_http_response};

fn run_fault(
    site: &SiteSpec,
    transport: &Arc<MockTransport>,
    expected: PluginErrorCode,
) -> PluginResponse {
    let mut state = MemorySealedState::default();
    seed_slot(
        &mut state,
        &site.site_id,
        &json!({"api_key": "fixture", "cookie": "fixture"}),
    );
    let service = PtAdapterService::new(transport.clone(), AdapterServiceConfig::default());
    let request = make_search_request(&site.site_id, "sample", None);
    let response = handle_plugin_request(&request, &service, &mut state);
    assert_eq!(
        response.status,
        PluginResponseStatus::Error,
        "{}",
        site.site_id
    );
    let error = response.error.as_ref().unwrap();
    assert_eq!(error.code, expected, "{}: {error:?}", site.site_id);
    assert!(!error.message.contains("private-marker"));
    assert!(response.data.is_none());
    assert_eq!(
        response.diagnostics.rate_limited,
        expected == PluginErrorCode::RateLimited
    );
    if expected == PluginErrorCode::RateLimited {
        let second = handle_plugin_request(&request, &service, &mut state);
        assert_eq!(second.error.unwrap().code, expected);
        assert!(second.diagnostics.retry_after_secs.is_some());
    } else {
        assert!(response.diagnostics.retry_after_secs.is_none());
    }
    let recorded = transport.recorded();
    assert_eq!(recorded.len(), 1, "redirect or retry for {}", site.site_id);
    assert_eq!(recorded[0].host, site.api_host);
    response
}

fn wire(status: u16, headers: &str, body: &[u8]) -> Arc<MockTransport> {
    let mut bytes = format!("HTTP/1.1 {status} Response\r\n{headers}\r\n").into_bytes();
    bytes.extend_from_slice(body);
    let reply = parse_http_response(&mut Cursor::new(bytes), MAX_RESPONSE_BYTES);
    Arc::new(MockTransport {
        responses: Mutex::new(vec![reply]),
        recorded: Mutex::new(Vec::new()),
    })
}

#[test]
fn all_sites_reject_redirects_and_recognize_expired_sessions() {
    let sites = site_registry();
    assert_eq!(sites.len(), 15);
    for site in sites {
        for status in [301, 302, 303, 307, 308] {
            for location in [
                "//other.invalid/login",
                "https://other.invalid/path",
                "http://other.invalid/login",
                "/maintenance?next=/login",
            ] {
                run_fault(
                    site,
                    &wire(status, &format!("Location: {location}\r\n"), b""),
                    PluginErrorCode::InvalidResponse,
                );
            }
            run_fault(
                site,
                &wire(
                    status,
                    "Location: /user/%6cogin.php?next=private-marker\r\n",
                    b"",
                ),
                PluginErrorCode::AuthFailed,
            );
        }
        for status in [401, 403, 419, 440] {
            run_fault(
                site,
                &wire(status, "", b"private-marker"),
                PluginErrorCode::AuthFailed,
            );
        }
        for gate in [
            "<form ACTION='/signin'><input type='password'></form>",
            "<html><INPUT NAME = password></html>",
            "\u{feff}<form action='login.php'></form>",
            r#"{"success":false,"code":"401","message":"private-marker"}"#,
            r#"{"status":403,"code":0,"data":[]}"#,
            r#"{"code":"TOKEN_EXPIRED","message":"private-marker"}"#,
            r#"{"error":"session expired: private-marker"}"#,
        ] {
            run_fault(
                site,
                &wire(200, "", gate.as_bytes()),
                PluginErrorCode::AuthFailed,
            );
        }
    }
}

#[test]
fn all_sites_apply_retry_after_bounds_and_block_immediate_retries() {
    for site in site_registry() {
        for (status, value, expected) in [
            (429, "nonsense", site.rate_limit.base_cooldown_secs),
            (429, "0", 1),
            (
                429,
                "18446744073709551616",
                site.rate_limit.max_cooldown_secs,
            ),
            (503, "21", 21),
        ] {
            let response = run_fault(
                site,
                &wire(status, &format!("rEtRy-AfTeR: {value}\r\n"), b""),
                PluginErrorCode::RateLimited,
            );
            assert_eq!(response.diagnostics.retry_after_secs, Some(expected));
        }
        let limited = MockTransport::with_json(
            200,
            &json!({"code": 429, "retry_after": 42, "message": "private-marker"}),
        );
        let response = run_fault(site, &limited, PluginErrorCode::RateLimited);
        assert_eq!(response.diagnostics.retry_after_secs, Some(42));
        run_fault(
            site,
            &wire(503, "Retry-After: invalid\r\n", b""),
            PluginErrorCode::UpstreamUnavailable,
        );
    }
}

#[test]
fn all_sites_fail_closed_on_corrupt_or_oversized_replies() {
    let too_large = vec![b' '; MAX_RESPONSE_BYTES + 1];
    let deep = format!("{}0{}", "[".repeat(160), "]".repeat(160));
    let dense = format!(r#"{{"data":[{}null]}}"#, r#"{"x":0},"#.repeat(30_000));
    for site in site_registry() {
        for body in [
            b"".as_slice(),
            b"\xff\xfe",
            b"{",
            b"null",
            b"<html>maintenance",
            b"<table class='torrents'><tr>",
            b"<table><tr><td><a href='details.php?id=9'>",
            deep.as_bytes(),
            dense.as_bytes(),
            br#"{"success":false,"message":"private-marker"}"#,
            br#"{"data":[null],"torrents":[null],"torrentList":[null]}"#,
        ] {
            run_fault(site, &wire(200, "", body), PluginErrorCode::InvalidResponse);
        }
        for (headers, body) in [
            ("Content-Length: 17\r\n", "abc"),
            ("Transfer-Encoding: chunked\r\n", "5\r\nabc"),
            ("Content-Length: 1048577\r\n", ""),
        ] {
            run_fault(
                site,
                &wire(200, headers, body.as_bytes()),
                PluginErrorCode::InvalidResponse,
            );
        }
        let oversized = MockTransport::with_response(HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: too_large.clone(),
        });
        run_fault(site, &oversized, PluginErrorCode::InvalidResponse);
    }
}

#[test]
fn successful_http_status_does_not_reset_api_backoff() {
    use std::time::Instant;
    let site = "mteam";
    let limiter = Arc::new(SiteRateLimiterRegistry::default());
    let previous = Instant::now().checked_sub(Duration::from_secs(10)).unwrap();
    assert_eq!(limiter.record_rate_limit_at(site, None, previous), 2);
    let service = PtAdapterService::with_rate_limiter(
        wire(200, "", br#"{"code":"429","data":[]}"#),
        limiter,
        AdapterServiceConfig::default(),
    );
    let mut state = MemorySealedState::default();
    seed_slot(&mut state, site, &json!({"api_key":"fixture"}));
    let response = handle_plugin_request(
        &make_search_request(site, "sample", None),
        &service,
        &mut state,
    );
    assert_eq!(response.diagnostics.retry_after_secs, Some(4));
}

#[test]
fn all_sites_reject_control_bytes_before_transport() {
    for site in site_registry() {
        for field in ["cookie", "api_key", "token", "csrf_token", "user_agent"] {
            let transport = MockTransport::with_json(200, &json!({}));
            let service = PtAdapterService::new(transport.clone(), AdapterServiceConfig::default());
            let mut state = MemorySealedState::default();
            let mut values = json!({"cookie": "fixture", "api_key": "fixture"});
            values[field] = json!("private-marker\r\n");
            seed_slot(&mut state, &site.site_id, &values);
            let request = make_search_request(&site.site_id, "sample", None);
            let response = handle_plugin_request(&request, &service, &mut state);
            assert_eq!(response.error.unwrap().code, PluginErrorCode::InvalidInput);
            assert!(transport.recorded().is_empty());
        }
    }
}

#[test]
fn valid_empty_listings_and_multibyte_results_are_distinct_from_faults() {
    for site in site_registry() {
        let mut state = MemorySealedState::default();
        seed_slot(
            &mut state,
            &site.site_id,
            &json!({"api_key": "fixture", "cookie": "fixture"}),
        );
        for count in [0, 150] {
            let title = "\u{1f31f}".repeat(520);
            let body = if site.protocol_family == ProtocolFamily::NexusphpHtmlSpecialized {
                let row = format!(
                    r#"<tr class="torrent_item"><td><a href="details.php?id=7">{title}</a></td></tr>"#
                );
                format!(
                    r#"<div class="torrent_group"><table class="torrents">{}</table></div>"#,
                    row.repeat(count)
                )
            } else {
                let rows = vec![json!({"id": 7, "name": title, "download_factor": "NaN"}); count];
                let key = match site.protocol_family {
                    ProtocolFamily::MilkieV1 => "torrents",
                    ProtocolFamily::TorrentleechJson => "torrentList",
                    _ => "data",
                };
                json!({key: rows}).to_string()
            };
            let service = PtAdapterService::new(
                wire(200, "", body.as_bytes()),
                AdapterServiceConfig::default(),
            );
            let mut request = make_search_request(&site.site_id, &"\u{1f31f}".repeat(128), None);
            request.payload["limit"] = json!(100);
            let response = handle_plugin_request(&request, &service, &mut state);
            assert_eq!(
                response.status,
                PluginResponseStatus::Ok,
                "{}: {:?}",
                site.site_id,
                response.error
            );
            let data = response.data.unwrap();
            assert_eq!(data["total"], count.min(100));
            if count > 0 {
                assert_eq!(
                    data["items"][0]["title"].as_str().unwrap().chars().count(),
                    512
                );
                assert_eq!(data["items"][0]["download_percent"], 100);
            }
        }
    }
}

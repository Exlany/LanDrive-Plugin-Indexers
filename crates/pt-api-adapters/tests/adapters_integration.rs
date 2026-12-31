//! Comprehensive offline integration tests covering all 15 specialized L2/L3 PT API adapters,
//! sealed credential injection, promo & H&R parsing, URL sanitization, 429/Retry-After backoff,
//! SSRF/allowlist enforcement, manifest parity, and `stdio-framed-jsonrpc-v1` dispatch.

use base64::Engine as _;
use landrive_plugin_pt_api_adapters::credentials::site_credential_slot_key;
use landrive_plugin_pt_api_adapters::pacing::SiteRateLimiterRegistry;
use landrive_plugin_pt_api_adapters::registry::{
    BUNDLED_SITES_V1_JSON, SiteRegistry, package_egress_hosts, package_site_ids, site_registry,
};
use landrive_plugin_pt_api_adapters::rpc::contract::{
    HealthStatus, InboundFrame, OutboundFrame, PLUGIN_EXT_ID, PLUGIN_ID, PluginErrorCode,
    PluginOperation, PluginOrdinaryConfig, PluginRequest, PluginResponseStatus,
    SUBSCRIPTION_BACKEND_CONTRACT,
};
use landrive_plugin_pt_api_adapters::rpc::{read_frame, write_frame};
use landrive_plugin_pt_api_adapters::sealed_state::{MemorySealedState, SealedStateBackend};
use landrive_plugin_pt_api_adapters::transport::{
    HttpHeaders, HttpResponse, HttpTransport, TransportError, is_public_ip, validate_egress_url,
};
use landrive_plugin_pt_api_adapters::{
    AdapterServiceConfig, PtAdapterService, handle_plugin_request, handle_stdio_exchange,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    host: String,
    path_and_query: String,
    headers: BTreeMap<String, String>,
    body: Option<Vec<u8>>,
}

#[derive(Debug)]
struct MockTransport {
    responses: Mutex<Vec<Result<HttpResponse, TransportError>>>,
    recorded: Mutex<Vec<RecordedRequest>>,
}

impl MockTransport {
    fn with_json(status: u16, body: &Value) -> Arc<Self> {
        Self::with_response(HttpResponse {
            status,
            headers: BTreeMap::from([("content-type".to_owned(), "application/json".to_owned())]),
            body: serde_json::to_vec(body).unwrap(),
        })
    }

    fn with_html(status: u16, html: &str) -> Arc<Self> {
        Self::with_response(HttpResponse {
            status,
            headers: BTreeMap::from([("content-type".to_owned(), "text/html".to_owned())]),
            body: html.as_bytes().to_vec(),
        })
    }

    fn with_response(resp: HttpResponse) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(vec![Ok(resp)]),
            recorded: Mutex::new(Vec::new()),
        })
    }

    fn recorded(&self) -> Vec<RecordedRequest> {
        self.recorded.lock().unwrap().clone()
    }
}

impl HttpTransport for MockTransport {
    fn request(
        &self,
        method: &str,
        host: &str,
        path_and_query: &str,
        headers: &HttpHeaders,
        body: Option<&[u8]>,
        _timeout: Duration,
        _max_response_bytes: usize,
    ) -> Result<HttpResponse, TransportError> {
        let plain_headers: BTreeMap<String, String> = headers
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().to_owned()))
            .collect();
        self.recorded.lock().unwrap().push(RecordedRequest {
            method: method.to_owned(),
            host: host.to_owned(),
            path_and_query: path_and_query.to_owned(),
            headers: plain_headers,
            body: body.map(<[u8]>::to_vec),
        });
        let mut queue = self.responses.lock().unwrap();
        if queue.is_empty() {
            return Err(TransportError::InvalidHttp(
                "mock transport queue exhausted".to_owned(),
            ));
        }
        queue.remove(0)
    }
}

fn seed_slot(state: &mut MemorySealedState, site_id: &str, value: &Value) {
    let bytes = serde_json::to_vec(value).unwrap();
    state
        .put(&site_credential_slot_key(site_id), &bytes, None)
        .unwrap();
}

fn make_search_request(site_id: &str, keyword: &str, imdb_id: Option<&str>) -> PluginRequest {
    let mut payload = json!({
        "site_id": site_id,
        "keyword": keyword,
        "page": 1,
        "limit": 20,
    });
    if let Some(imdb) = imdb_id {
        payload["imdb_id"] = json!(imdb);
    }
    PluginRequest {
        contract_version: SUBSCRIPTION_BACKEND_CONTRACT.to_owned(),
        invocation_id: format!("inv-{site_id}"),
        operation: PluginOperation::Search,
        locale: "en-US".to_owned(),
        deadline_ms: 10_000,
        config: None,
        payload,
    }
}

#[test]
fn mteam_v2_token_json_search_promo_hr_and_url_sanitization() {
    let fixture = json!({
        "code": "0",
        "message": "SUCCESS",
        "data": {
            "data": [
                {
                    "id": "901234",
                    "name": "Example.Film.2025.2160p.UHD.BluRay",
                    "smallDescr": "Sample release with Atmos",
                    "size": "48318382080",
                    "category": "419",
                    "createdDate": "2026-01-10T12:00:00Z",
                    "imdb": "https://www.imdb.com/title/tt1234567/",
                    "tmdb": "603",
                    "labelsNew": ["H&R", "4K"],
                    "downloadUrl": "https://api.m-team.cc/api/torrent/dl?id=901234&sign=stripme",
                    "status": {
                        "seeders": "84",
                        "leechers": "7",
                        "discount": "_2X_FREE"
                    }
                },
                {
                    "id": "901235",
                    "name": "Example.Film.2025.1080p.WEB-DL",
                    "size": 5_368_709_120_u64,
                    "downloadUrl": "https://evil.example.org/phish.torrent",
                    "status": {
                        "seeders": 12,
                        "leechers": 3,
                        "discount": "PERCENT_50"
                    }
                }
            ]
        }
    });

    let transport = MockTransport::with_json(200, &fixture);
    let mut state = MemorySealedState::default();
    seed_slot(&mut state, "mteam", &json!({ "api_key": "mt-slot-01" }));

    let service = PtAdapterService::new(transport.clone(), AdapterServiceConfig::default());
    let req = make_search_request("mteam", "Example Film", None);
    let resp = handle_plugin_request(&req, &service, &mut state);

    assert_eq!(resp.status, PluginResponseStatus::Ok);
    let data = resp.data.unwrap();
    assert_eq!(data["site_id"], "mteam");
    assert_eq!(data["protocol_family"], "mteam_v2");
    assert_eq!(data["total"], 2);

    let first = &data["items"][0];
    assert_eq!(first["torrent_id"], "901234");
    assert_eq!(first["seeders"], 84);
    assert_eq!(first["leechers"], 7);
    assert_eq!(first["download_percent"], 0);
    assert_eq!(first["upload_percent"], 200);
    assert_eq!(first["download_factor"], 0.0);
    assert_eq!(first["upload_factor"], 2.0);
    assert_eq!(first["hit_and_run"], true);
    assert_eq!(first["imdb_id"], "tt1234567");
    assert_eq!(first["tmdb_id"], "603");
    // Sensitive `sign` query param stripped by URL sanitizer.
    assert_eq!(
        first["download_url"],
        "https://api.m-team.cc/api/torrent/dl?id=901234"
    );

    // Foreign malicious downloadUrl rejected and replaced with allowlisted canonical endpoint.
    let second = &data["items"][1];
    assert_eq!(second["download_percent"], 50);
    assert_eq!(second["upload_percent"], 100);
    assert_eq!(second["hit_and_run"], false);
    assert_eq!(
        second["download_url"],
        "https://api.m-team.cc/api/torrent/genDlToken?id=901235"
    );

    let recorded = transport.recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].method, "POST");
    assert_eq!(recorded[0].host, "api.m-team.cc");
    assert_eq!(recorded[0].path_and_query, "/api/torrent/search");
    assert_eq!(
        recorded[0].headers.get("x-api-key").map(String::as_str),
        Some("mt-slot-01")
    );
    let sent_body: Value = serde_json::from_slice(recorded[0].body.as_ref().unwrap()).unwrap();
    assert_eq!(sent_body["keyword"], "Example Film");
}

#[test]
fn zhuque_tnode_json_search_injects_cookie_and_csrf_headers() {
    let fixture = json!({
        "status": 200,
        "data": {
            "torrents": [
                {
                    "id": 7788,
                    "title": "Zhuque.Sample.2026.2160p",
                    "subtitle": "Clean-room TNode fixture",
                    "size": 21_474_836_480_u64,
                    "seeders": 42,
                    "leechers": 5,
                    "promotion": { "download": 0.0, "upload": 2.0 },
                    "hr_time": 72,
                    "imdb_id": "tt7654321",
                    "tmdb_id": 157_336
                }
            ]
        }
    });

    let transport = MockTransport::with_json(200, &fixture);
    let mut state = MemorySealedState::default();
    seed_slot(
        &mut state,
        "zhuque",
        &json!({ "cookie": "zq=ok1", "csrf_token": "csrf-01" }),
    );

    let service = PtAdapterService::new(transport.clone(), AdapterServiceConfig::default());
    let resp = handle_plugin_request(
        &make_search_request("zhuque", "Sample", Some("tt7654321")),
        &service,
        &mut state,
    );

    assert_eq!(resp.status, PluginResponseStatus::Ok);
    let item = &resp.data.unwrap()["items"][0];
    assert_eq!(item["download_percent"], 0);
    assert_eq!(item["upload_percent"], 200);
    assert_eq!(item["hit_and_run"], true);
    assert_eq!(item["imdb_id"], "tt7654321");
    assert_eq!(item["tmdb_id"], "157336");

    let recorded = transport.recorded();
    assert_eq!(recorded[0].host, "zhuque.in");
    assert!(recorded[0].path_and_query.contains("imdb=tt7654321"));
    assert_eq!(
        recorded[0].headers.get("Cookie").map(String::as_str),
        Some("zq=ok1")
    );
    assert_eq!(
        recorded[0].headers.get("X-Csrf-Token").map(String::as_str),
        Some("csrf-01")
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn nexusphp_json_family_covers_all_seven_custom_api_sites() {
    struct Case {
        site_id: &'static str,
        expected_host: &'static str,
        cred: Value,
        fixture: Value,
        expect_dl: u16,
        expect_ul: u16,
        expect_hr: bool,
    }

    let cases = vec![
        Case {
            site_id: "hddolby",
            expected_host: "api.hddolby.com",
            cred: json!({ "api_key": "hd-k1" }),
            fixture: json!({
                "status": 0,
                "data": [{
                    "id": 101,
                    "name": "HDDolby.DV.2160p",
                    "small_descr": "Dolby Vision Sample",
                    "size": 32_212_254_720_u64,
                    "seeders": 35,
                    "leechers": 2,
                    "sp_state": 4,
                    "hr": 1,
                    "imdb_id": "tt1111111",
                    "tmdb_id": "27205"
                }]
            }),
            expect_dl: 0,
            expect_ul: 200,
            expect_hr: true,
        },
        Case {
            site_id: "rousipro",
            expected_host: "rousi.pro",
            cred: json!({ "token": "rp-t1" }),
            fixture: json!({
                "code": 0,
                "data": {
                    "torrents": [{
                        "id": "rp-202",
                        "title": "RousiPro.REMUX.1080p",
                        "size": 18_000_000_000_u64,
                        "seeders": 20,
                        "leechers": 4,
                        "promotion": "FREE",
                        "hit_and_run": false,
                        "imdb_id": "tt2222222",
                        "tmdb_id": "550"
                    }]
                }
            }),
            expect_dl: 0,
            expect_ul: 100,
            expect_hr: false,
        },
        Case {
            site_id: "piggo",
            expected_host: "piggo.me",
            cred: json!({ "api_key": "pg-k1", "cookie": "pg=ok" }),
            fixture: json!({
                "status": 0,
                "data": [{
                    "id": 303,
                    "name": "PigGo.Anime.1080p",
                    "size": 4_294_967_296_u64,
                    "seeders": 15,
                    "leechers": 1,
                    "sp_state": 5,
                    "is_hr": true
                }]
            }),
            expect_dl: 50,
            expect_ul: 100,
            expect_hr: true,
        },
        Case {
            site_id: "sunnypt",
            expected_host: "sunnypt.top",
            cred: json!({ "api_key": "sn-k1" }),
            fixture: json!({
                "code": 0,
                "data": {
                    "list": [{
                        "id": 404,
                        "title": "SunnyPT.Doc.2160p",
                        "size": "8.5 GB",
                        "seeders": 9,
                        "leechers": 0,
                        "discount": "30%",
                        "hr": false
                    }]
                }
            }),
            expect_dl: 30,
            expect_ul: 100,
            expect_hr: false,
        },
        Case {
            site_id: "yemapt",
            expected_host: "api.yemapt.org",
            cred: json!({ "token": "ym-t1" }),
            fixture: json!({
                "code": 0,
                "data": {
                    "list": [{
                        "id": 505,
                        "title": "YemaPT.Drama.S01",
                        "fileSize": 10_737_418_240_u64,
                        "seedNum": 51,
                        "leechNum": 6,
                        "promoType": "2XHALF",
                        "isHr": true,
                        "imdbId": "tt3333333",
                        "tmdbId": "1396"
                    }]
                }
            }),
            expect_dl: 50,
            expect_ul: 200,
            expect_hr: true,
        },
        Case {
            site_id: "stageabove",
            expected_host: "www.stageabove.top",
            cred: json!({ "api_key": "sa-k1" }),
            fixture: json!({
                "data": [{
                    "id": "606",
                    "attributes": {
                        "name": "StageAbove.Concert.1080p",
                        "size": 12_884_901_888_u64,
                        "seeders": 27,
                        "leechers": 3,
                        "freeleech": "100%",
                        "double_upload": true,
                        "hit_and_run": false,
                        "imdb_id": "tt4444444",
                        "tmdb_id": "12345",
                        "download_link": "https://www.stageabove.top/torrents/download/606"
                    }
                }]
            }),
            expect_dl: 0,
            expect_ul: 200,
            expect_hr: false,
        },
        Case {
            site_id: "hxpt",
            expected_host: "api.hxpt.org",
            cred: json!({ "token": "hx-t1" }),
            fixture: json!({
                "success": true,
                "data": {
                    "items": [{
                        "id": "flux-707",
                        "title": "HXPT.FluxTorrent.4K",
                        "size_bytes": 25_000_000_000_u64,
                        "seeders": 64,
                        "leechers": 8,
                        "free_factor": 0.0,
                        "upload_factor": 1.0,
                        "hr_required": true,
                        "imdb": "tt5555555",
                        "tmdb": "9988"
                    }]
                }
            }),
            expect_dl: 0,
            expect_ul: 100,
            expect_hr: true,
        },
    ];

    for case in cases {
        let transport = MockTransport::with_json(200, &case.fixture);
        let mut state = MemorySealedState::default();
        seed_slot(&mut state, case.site_id, &case.cred);

        let service = PtAdapterService::new(transport.clone(), AdapterServiceConfig::default());
        let resp = handle_plugin_request(
            &make_search_request(case.site_id, "sample", None),
            &service,
            &mut state,
        );
        assert_eq!(
            resp.status,
            PluginResponseStatus::Ok,
            "site {} failed: {:?}",
            case.site_id,
            resp.error
        );
        let data = resp.data.unwrap();
        assert_eq!(data["site_id"], case.site_id);
        assert_eq!(data["protocol_family"], "nexusphp_json");
        assert_eq!(data["total"], 1);
        let item = &data["items"][0];
        assert_eq!(item["download_percent"], case.expect_dl);
        assert_eq!(item["upload_percent"], case.expect_ul);
        assert_eq!(item["hit_and_run"], case.expect_hr);
        assert!(
            item["download_url"]
                .as_str()
                .unwrap()
                .starts_with("https://")
        );
        if case.site_id == "yemapt" {
            assert_eq!(
                item["details_url"].as_str(),
                Some("https://www.yemapt.org/#/torrent/detail/505")
            );
        }
        assert_eq!(transport.recorded()[0].host, case.expected_host);
    }
}

#[test]
fn haidan_grouped_html_inherits_parent_metadata() {
    let haidan_html = r#"
    <div class="torrent_group">
      <span class="video_name_str">Interstellar (2014)</span>
      <a href="https://www.imdb.com/title/tt0816692/">IMDb</a>
      <a href="https://www.themoviedb.org/movie/157336">TMDB</a>
      <div class="torrent_item">
        <a class="torrent_name" href="details.php?id=8001">Interstellar.2014.2160p.REMUX</a>
        <div class="video_size">68.5 GB</div>
        <div class="seeder_col">91</div>
        <div class="leecher_col">6</div>
        <img class="pro_free2up" alt="2xFree" />
        <span class="hitandrun">H&amp;R</span>
        <a href="download.php?id=8001">Download</a>
      </div>
      <div class="torrent_item">
        <a class="torrent_name" href="details.php?id=8002">Interstellar.2014.1080p.BluRay</a>
        <div class="video_size">15.2 GB</div>
        <div class="seeder_col">34</div>
        <div class="leecher_col">2</div>
        <a href="download.php?id=8002">Download</a>
      </div>
    </div>
    "#;
    let t_haidan = MockTransport::with_html(200, haidan_html);
    let mut state = MemorySealedState::default();
    seed_slot(&mut state, "haidan", &json!({ "cookie": "hd=ok" }));
    let svc = PtAdapterService::new(t_haidan, AdapterServiceConfig::default());
    let resp = handle_plugin_request(
        &make_search_request("haidan", "Interstellar", None),
        &svc,
        &mut state,
    );
    assert_eq!(resp.status, PluginResponseStatus::Ok);
    let items = resp.data.unwrap()["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["torrent_id"], "8001");
    assert_eq!(items[0]["imdb_id"], "tt0816692");
    assert_eq!(items[0]["tmdb_id"], "157336");
    assert_eq!(items[0]["subtitle"], "Interstellar (2014)");
    assert_eq!(items[0]["download_percent"], 0);
    assert_eq!(items[0]["upload_percent"], 200);
    assert_eq!(items[0]["hit_and_run"], true);
    assert_eq!(items[1]["imdb_id"], "tt0816692");
    assert_eq!(items[1]["download_percent"], 100);
    assert_eq!(items[1]["hit_and_run"], false);
}

#[test]
fn hdwing_hdarea_and_colapt_specialized_parsers_extract_promo_and_hr() {
    let mut state = MemorySealedState::default();

    let hdwing_html = r#"
    <table class="torrent_list">
      <tr>
        <td>
          <h3><a href="details.php?id=8101">HDWing.Movie.2025.2160p</a></h3>
          <h4>Director Cut Edition</h4>
          <img class="pro_50pct" alt="50%" />
          <span class="act_hr">H&amp;R</span>
          <a href="https://www.imdb.com/title/tt6666666/">IMDb</a>
          <a href="download.php?id=8101">DL</a>
        </td>
        <td class="t_size">24.0 GB</td>
        <td class="t_torrents">55</td>
        <td class="t_leech">9</td>
      </tr>
    </table>
    "#;
    let wing_transport = MockTransport::with_html(200, hdwing_html);
    seed_slot(&mut state, "hdwing", &json!({ "cookie": "hw=ok" }));
    let wing_svc = PtAdapterService::new(wing_transport, AdapterServiceConfig::default());
    let wing_resp = handle_plugin_request(
        &make_search_request("hdwing", "Movie", None),
        &wing_svc,
        &mut state,
    );
    assert_eq!(wing_resp.status, PluginResponseStatus::Ok);
    let wing_item = &wing_resp.data.unwrap()["items"][0];
    assert_eq!(wing_item["torrent_id"], "8101");
    assert_eq!(wing_item["subtitle"], "Director Cut Edition");
    assert_eq!(wing_item["seeders"], 55);
    assert_eq!(wing_item["leechers"], 9);
    assert_eq!(wing_item["download_percent"], 50);
    assert_eq!(wing_item["hit_and_run"], true);
    assert_eq!(wing_item["imdb_id"], "tt6666666");

    let hdarea_html = r#"
    <table class="torrents">
      <tr>
        <td><a href="details.php?id=8201" title="HDArea.Series.S02.1080p">Short</a><br/><span class="small_descr">Complete Season 2</span><img class="pro_free" /><span class="hitandrun">H&amp;R</span><a href="download.php?id=8201">DL</a></td>
        <td>14.5 GB</td>
        <td>63</td>
        <td>4</td>
      </tr>
    </table>
    "#;
    let area_transport = MockTransport::with_html(200, hdarea_html);
    seed_slot(&mut state, "hdarea", &json!({ "cookie": "ha=ok" }));
    let area_svc = PtAdapterService::new(area_transport, AdapterServiceConfig::default());
    let area_resp = handle_plugin_request(
        &make_search_request("hdarea", "Series", None),
        &area_svc,
        &mut state,
    );
    assert_eq!(area_resp.status, PluginResponseStatus::Ok);
    let area_item = &area_resp.data.unwrap()["items"][0];
    assert_eq!(area_item["title"], "HDArea.Series.S02.1080p");
    assert_eq!(area_item["subtitle"], "Complete Season 2");
    assert_eq!(area_item["download_percent"], 0);
    assert_eq!(area_item["hit_and_run"], true);
    assert_eq!(area_item["seeders"], 63);
    assert_eq!(area_item["leechers"], 4);

    let colapt_json = json!({
        "code": 0,
        "data": [{
            "id": 8301,
            "name": "ColaPT.Hybrid.JSON.4K",
            "size": 9_000_000_000_u64,
            "seeders": 29,
            "leechers": 1,
            "sp_state": 2,
            "hr": false
        }]
    });
    let cola_transport = MockTransport::with_json(200, &colapt_json);
    seed_slot(&mut state, "colapt", &json!({ "api_key": "cp-k1" }));
    let cola_svc = PtAdapterService::new(cola_transport, AdapterServiceConfig::default());
    let cola_resp = handle_plugin_request(
        &make_search_request("colapt", "Hybrid", None),
        &cola_svc,
        &mut state,
    );
    assert_eq!(cola_resp.status, PluginResponseStatus::Ok);
    assert_eq!(cola_resp.data.unwrap()["items"][0]["download_percent"], 0);
}

#[test]
fn torrentleech_and_milkie_adapters_parse_fields_and_inject_headers() {
    let tl_fixture = json!({
        "torrentList": [
            {
                "fid": "991001",
                "filename": "Sample.Movie.2025.2160p.torrent",
                "name": "Sample Movie 2025 2160p",
                "size": 16_106_127_360_u64,
                "seeders": 140,
                "leechers": 11,
                "tags": ["FREELEECH", "H&R"],
                "imdbID": "tt8888888",
                "tmdbID": "77777",
                "addedTimestamp": "2026-01-01 00:00:00",
                "categoryID": 47
            }
        ]
    });
    let t_tl = MockTransport::with_json(200, &tl_fixture);
    let mut state = MemorySealedState::default();
    seed_slot(&mut state, "torrentleech", &json!({ "cookie": "tl=ok1" }));
    let svc_tl = PtAdapterService::new(t_tl.clone(), AdapterServiceConfig::default());
    let resp_tl = handle_plugin_request(
        &make_search_request("torrentleech", "Sample", Some("tt8888888")),
        &svc_tl,
        &mut state,
    );
    assert_eq!(resp_tl.status, PluginResponseStatus::Ok);
    let tl_item = &resp_tl.data.unwrap()["items"][0];
    assert_eq!(tl_item["download_percent"], 0);
    assert_eq!(tl_item["hit_and_run"], true);
    assert_eq!(tl_item["imdb_id"], "tt8888888");
    assert_eq!(tl_item["tmdb_id"], "77777");
    assert_eq!(
        tl_item["download_url"],
        "https://www.torrentleech.org/download/991001/Sample.Movie.2025.2160p.torrent"
    );
    assert_eq!(
        t_tl.recorded()[0].path_and_query,
        "/torrents/browse/list/imdbID/tt8888888/page/1"
    );

    let milkie_fixture = json!({
        "hits": 1,
        "torrents": [
            {
                "id": "mk-42",
                "releaseName": "Sample.Show.S01E01.1080p",
                "size": 2_147_483_648_u64,
                "seeders": 88,
                "leechers": 4,
                "freeleech": true,
                "doubleUpload": true,
                "hr": false,
                "imdbId": "tt9999999",
                "tmdbId": "54321",
                "createdAt": "2026-01-02T00:00:00Z",
                "category": "TV"
            }
        ]
    });
    let t_mk = MockTransport::with_json(200, &milkie_fixture);
    seed_slot(&mut state, "milkie", &json!({ "api_key": "mk-k1" }));
    let svc_mk = PtAdapterService::new(t_mk.clone(), AdapterServiceConfig::default());
    let resp_mk = handle_plugin_request(
        &make_search_request("milkie", "Sample Show", None),
        &svc_mk,
        &mut state,
    );
    assert_eq!(resp_mk.status, PluginResponseStatus::Ok);
    let mk_item = &resp_mk.data.unwrap()["items"][0];
    assert_eq!(mk_item["download_percent"], 0);
    assert_eq!(mk_item["upload_percent"], 200);
    assert_eq!(mk_item["hit_and_run"], false);
    assert_eq!(
        mk_item["download_url"],
        "https://milkie.cc/api/v1/torrents/mk-42/torrent"
    );
    assert_eq!(
        t_mk.recorded()[0]
            .headers
            .get("x-milkie-auth")
            .map(String::as_str),
        Some("mk-k1")
    );
}

#[test]
fn rate_limit_429_retry_after_triggers_cooldown_without_hitting_transport_again() {
    let transport = MockTransport::with_response(HttpResponse {
        status: 429,
        headers: BTreeMap::from([("retry-after".to_owned(), "60".to_owned())]),
        body: b"Too Many Requests".to_vec(),
    });
    let mut state = MemorySealedState::default();
    seed_slot(&mut state, "milkie", &json!({ "api_key": "mk-k1" }));

    let rate_limiter = Arc::new(SiteRateLimiterRegistry::default());
    let service = PtAdapterService::with_rate_limiter(
        transport.clone(),
        rate_limiter,
        AdapterServiceConfig::default(),
    );

    let req = make_search_request("milkie", "RateLimitTest", None);
    let first = handle_plugin_request(&req, &service, &mut state);
    assert_eq!(first.status, PluginResponseStatus::Error);
    assert_eq!(
        first.error.as_ref().unwrap().code,
        PluginErrorCode::RateLimited
    );
    assert!(first.diagnostics.rate_limited);
    assert_eq!(first.diagnostics.retry_after_secs, Some(60));
    assert_eq!(transport.recorded().len(), 1);

    // Second request during cooldown short-circuits immediately without invoking transport.
    let second = handle_plugin_request(&req, &service, &mut state);
    assert_eq!(second.status, PluginResponseStatus::Error);
    assert_eq!(
        second.error.as_ref().unwrap().code,
        PluginErrorCode::RateLimited
    );
    assert!(second.diagnostics.retry_after_secs.unwrap_or(0) >= 58);
    assert_eq!(transport.recorded().len(), 1);
}

#[test]
fn prefer_freeleech_sorts_free_and_2x_ahead_of_normal() {
    let fixture = json!({
        "torrents": [
            { "id": "1", "releaseName": "Normal.1080p", "size": 1000, "seeders": 200, "leechers": 5, "freeleech": false, "doubleUpload": false },
            { "id": "2", "releaseName": "Free.1080p", "size": 1000, "seeders": 20, "leechers": 1, "freeleech": true, "doubleUpload": false },
            { "id": "3", "releaseName": "TwoXFree.2160p", "size": 1000, "seeders": 5, "leechers": 1, "freeleech": true, "doubleUpload": true }
        ]
    });
    let transport = MockTransport::with_json(200, &fixture);
    let mut state = MemorySealedState::default();
    seed_slot(&mut state, "milkie", &json!({ "api_key": "mk-k1" }));

    let cfg = AdapterServiceConfig::default().with_ordinary_config(&PluginOrdinaryConfig {
        enabled_site_ids: None,
        min_interval_ms: Some(500),
        prefer_freeleech: Some(true),
    });
    let service = PtAdapterService::new(transport, cfg);
    let resp = handle_plugin_request(
        &make_search_request("milkie", "SortTest", None),
        &service,
        &mut state,
    );
    let items = resp.data.unwrap()["items"].as_array().unwrap().clone();
    assert_eq!(items[0]["torrent_id"], "3");
    assert_eq!(items[1]["torrent_id"], "2");
    assert_eq!(items[2]["torrent_id"], "1");
}

#[test]
fn stdio_framed_jsonrpc_health_check_roundtrip() {
    let mut in_buf = Vec::new();
    let health_frame = InboundFrame::HealthCheck {
        invocation_id: "hc-01".to_owned(),
    };
    write_frame(&mut in_buf, &serde_json::to_vec(&health_frame).unwrap()).unwrap();
    for call_id in 1..=15u32 {
        let reply = json!({
            "frame_type": "sealed_state_response",
            "call_id": call_id,
            "outcome": { "status": "ok", "result": { "op": "get", "found": false } }
        });
        write_frame(&mut in_buf, &serde_json::to_vec(&reply).unwrap()).unwrap();
    }

    let mut out_buf = Vec::new();
    let transport = MockTransport::with_json(200, &json!({}));
    handle_stdio_exchange(
        &mut Cursor::new(in_buf),
        &mut out_buf,
        transport,
        Arc::new(SiteRateLimiterRegistry::default()),
    )
    .unwrap();

    let mut out_cursor = Cursor::new(out_buf);
    let mut final_frame = None;
    let mut callback_count = 0usize;
    while let Ok(raw) = read_frame(&mut out_cursor) {
        let frame: OutboundFrame = serde_json::from_slice(&raw).unwrap();
        match frame {
            OutboundFrame::SealedStateRequest { .. } => callback_count += 1,
            other => final_frame = Some(other),
        }
    }
    assert_eq!(callback_count, 15);
    let Some(OutboundFrame::HealthCheckResponse {
        invocation_id,
        report,
    }) = final_frame
    else {
        panic!("expected HealthCheckResponse");
    };
    assert_eq!(invocation_id, "hc-01");
    assert_eq!(report.status, HealthStatus::NotConfigured);
    assert_eq!(report.supported_site_count, 15);
    assert_eq!(report.configured_site_count, 0);
}

#[test]
fn stdio_framed_jsonrpc_search_with_sealed_state_callbacks() {
    let mut search_in = Vec::new();
    let search_frame = InboundFrame::PluginRequest {
        request: make_search_request("milkie", "StdioRoundtrip", None),
    };
    write_frame(&mut search_in, &serde_json::to_vec(&search_frame).unwrap()).unwrap();
    let cred_b64 = base64::engine::general_purpose::STANDARD
        .encode(serde_json::to_vec(&json!({ "api_key": "mk-rpc" })).unwrap());
    write_frame(
        &mut search_in,
        &serde_json::to_vec(&json!({
            "frame_type": "sealed_state_response",
            "call_id": 1,
            "outcome": {
                "status": "ok",
                "result": { "op": "get", "found": true, "value_base64": cred_b64, "revision": 1 }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    write_frame(
        &mut search_in,
        &serde_json::to_vec(&json!({
            "frame_type": "sealed_state_response",
            "call_id": 2,
            "outcome": { "status": "ok", "result": { "op": "get", "found": false } }
        }))
        .unwrap(),
    )
    .unwrap();

    let mock_resp = MockTransport::with_json(
        200,
        &json!({
            "torrents": [{
                "id": "mk-stdio-1",
                "releaseName": "Stdio.Verified.2160p",
                "size": 1_073_741_824_u64,
                "seeders": 19,
                "leechers": 2,
                "freeleech": true
            }]
        }),
    );
    let mut search_out = Vec::new();
    handle_stdio_exchange(
        &mut Cursor::new(search_in),
        &mut search_out,
        mock_resp,
        Arc::new(SiteRateLimiterRegistry::default()),
    )
    .unwrap();

    let mut cursor = Cursor::new(search_out);
    let mut final_resp = None;
    while let Ok(raw) = read_frame(&mut cursor) {
        let frame: OutboundFrame = serde_json::from_slice(&raw).unwrap();
        if let OutboundFrame::PluginResponse { response } = frame {
            final_resp = Some(response);
        }
    }
    let resp = final_resp.expect("expected PluginResponse");
    assert_eq!(resp.status, PluginResponseStatus::Ok);
    assert_eq!(resp.data.unwrap()["items"][0]["torrent_id"], "mk-stdio-1");
}

#[test]
fn ssrf_and_allowlist_and_manifest_egress_parity_hold() {
    assert_eq!(site_registry().len(), 15);
    assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(validate_egress_url("http://milkie.cc/api/v1/torrents").is_err());
    assert!(validate_egress_url("https://unlisted.example.com/api").is_err());

    let mut all_manifest_domains = Vec::new();
    let mut all_manifest_sites = Vec::new();
    for (plugin_id, rel_path) in [
        (
            PLUGIN_ID,
            "../../plugins/pt-api-adapters/landrive.plugin.json",
        ),
        (
            PLUGIN_EXT_ID,
            "../../plugins/pt-api-adapters-ext/landrive.plugin.json",
        ),
    ] {
        let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel_path);
        let raw = std::fs::read_to_string(&manifest_path).expect("manifest exists");
        SiteRegistry::bundled()
            .verify_manifest_egress_allowlist(plugin_id, &raw)
            .expect("manifest egress_allowlist must match sites.v1.json");
        let doc: Value = serde_json::from_str(&raw).unwrap();
        let entries = doc["egress_allowlist"].as_array().unwrap();
        assert!(
            entries.len() <= 8,
            "{plugin_id} egress_allowlist exceeds host ceiling 8: {}",
            entries.len()
        );
        let mut manifest_domains: Vec<String> = entries
            .iter()
            .map(|entry| {
                assert_eq!(entry["port"], 443);
                entry["domain"].as_str().unwrap().to_owned()
            })
            .collect();
        manifest_domains.sort();

        let expected_domains: Vec<String> = package_egress_hosts(plugin_id)
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(manifest_domains, expected_domains);
        all_manifest_domains.extend(manifest_domains);
        all_manifest_sites.extend(package_site_ids(plugin_id));
    }

    all_manifest_domains.sort();
    let unique_count = {
        let mut dedup = all_manifest_domains.clone();
        dedup.dedup();
        dedup.len()
    };
    assert_eq!(unique_count, 15);
    assert_eq!(all_manifest_sites.len(), 15);
}

#[test]
fn error_paths_cover_missing_credentials_auth_failure_login_gate_and_unknown_site() {
    let transport = MockTransport::with_json(401, &json!({ "error": "unauthorized" }));
    let mut state = MemorySealedState::default();
    let svc = PtAdapterService::new(transport.clone(), AdapterServiceConfig::default());

    // 1. Missing credentials -> NotConfigured (transport never invoked).
    let missing = handle_plugin_request(
        &make_search_request("mteam", "NoCreds", None),
        &svc,
        &mut state,
    );
    assert_eq!(missing.status, PluginResponseStatus::Error);
    assert_eq!(
        missing.error.as_ref().unwrap().code,
        PluginErrorCode::NotConfigured
    );
    assert!(transport.recorded().is_empty());

    // 2. HTTP 401 -> AuthFailed.
    seed_slot(&mut state, "mteam", &json!({ "api_key": "bad-k" }));
    let unauth = handle_plugin_request(
        &make_search_request("mteam", "BadKey", None),
        &svc,
        &mut state,
    );
    assert_eq!(
        unauth.error.as_ref().unwrap().code,
        PluginErrorCode::AuthFailed
    );

    // 3. HTML login redirect page -> AuthFailed.
    let login_transport = MockTransport::with_html(
        200,
        r#"<html><body><form action="takelogin.php"><input name="password" /></form></body></html>"#,
    );
    let html_svc = PtAdapterService::new(login_transport, AdapterServiceConfig::default());
    seed_slot(&mut state, "haidan", &json!({ "cookie": "expired=1" }));
    let expired = handle_plugin_request(
        &make_search_request("haidan", "ExpiredSession", None),
        &html_svc,
        &mut state,
    );
    assert_eq!(
        expired.error.as_ref().unwrap().code,
        PluginErrorCode::AuthFailed
    );

    // 4. Unknown site -> NotFound.
    let unknown = handle_plugin_request(
        &make_search_request("unknown-tracker", "Test", None),
        &svc,
        &mut state,
    );
    assert_eq!(
        unknown.error.as_ref().unwrap().code,
        PluginErrorCode::NotFound
    );

    // 5. ListAdapters returns all 15 specialized sites.
    let list_req = PluginRequest {
        contract_version: SUBSCRIPTION_BACKEND_CONTRACT.to_owned(),
        invocation_id: "inv-list".to_owned(),
        operation: PluginOperation::ListAdapters,
        locale: "en-US".to_owned(),
        deadline_ms: 5_000,
        config: None,
        payload: json!({}),
    };
    let listed = handle_plugin_request(&list_req, &svc, &mut state);
    assert_eq!(listed.status, PluginResponseStatus::Ok);
    assert_eq!(listed.data.unwrap()["count"], 15);
}

#[test]
fn http_302_login_redirect_and_empty_enabled_sites() {
    let mut state = MemorySealedState::default();
    seed_slot(
        &mut state,
        "torrentleech",
        &json!({ "cookie": "expired=1" }),
    );
    seed_slot(&mut state, "milkie", &json!({ "api_key": "mk-k1" }));

    // 1. HTTP 302 redirect to login path -> AuthFailed.
    let login_302 = MockTransport::with_response(HttpResponse {
        status: 302,
        headers: BTreeMap::from([(
            "location".to_owned(),
            "https://www.torrentleech.org/user/account/login".to_owned(),
        )]),
        body: Vec::new(),
    });
    let svc_302 = PtAdapterService::new(login_302, AdapterServiceConfig::default());
    let resp_302 = handle_plugin_request(
        &make_search_request("torrentleech", "Expired302", None),
        &svc_302,
        &mut state,
    );
    assert_eq!(resp_302.status, PluginResponseStatus::Error);
    assert_eq!(
        resp_302.error.as_ref().unwrap().code,
        PluginErrorCode::AuthFailed
    );

    // Non-login HTTP 302 redirect -> InvalidResponse.
    let other_302 = MockTransport::with_response(HttpResponse {
        status: 302,
        headers: BTreeMap::from([("location".to_owned(), "/maintenance".to_owned())]),
        body: Vec::new(),
    });
    let svc_other_302 = PtAdapterService::new(other_302, AdapterServiceConfig::default());
    let resp_other_302 = handle_plugin_request(
        &make_search_request("torrentleech", "Maint302", None),
        &svc_other_302,
        &mut state,
    );
    assert_eq!(
        resp_other_302.error.as_ref().unwrap().code,
        PluginErrorCode::InvalidResponse
    );

    // 2. enabled_site_ids: Some(vec![]) disables ALL sites (does not enable all).
    let cfg_empty = AdapterServiceConfig::default().with_ordinary_config(&PluginOrdinaryConfig {
        enabled_site_ids: Some(vec![]),
        min_interval_ms: None,
        prefer_freeleech: None,
    });
    let empty_svc = PtAdapterService::new(MockTransport::with_json(200, &json!({})), cfg_empty);
    let disabled_resp = handle_plugin_request(
        &make_search_request("milkie", "DisabledCheck", None),
        &empty_svc,
        &mut state,
    );
    assert_eq!(disabled_resp.status, PluginResponseStatus::Error);
    assert_eq!(
        disabled_resp.error.as_ref().unwrap().code,
        PluginErrorCode::NotConfigured
    );
}

#[test]
fn adversarial_id_url_encoding_field_clamping_and_negative_codes() {
    let mut state = MemorySealedState::default();
    seed_slot(&mut state, "milkie", &json!({ "api_key": "mk-k1" }));
    seed_slot(&mut state, "mteam", &json!({ "api_key": "mt-k1" }));

    // 1. Adversarial unencoded upstream ID and oversized output fields are encoded & clamped.
    let long_id = format!("../evil&extra=1{}", "a".repeat(200));
    let long_cat = "c".repeat(200);
    let long_ts = "2".repeat(120);
    let milkie_adv = MockTransport::with_json(
        200,
        &json!({
            "torrents": [{
                "id": long_id,
                "releaseName": "Adversarial.ID.Test.1080p",
                "size": "1,024 GB",
                "seeders": 7,
                "leechers": 1,
                "createdAt": long_ts,
                "category": long_cat
            }]
        }),
    );
    let adv_svc = PtAdapterService::new(milkie_adv, AdapterServiceConfig::default());
    let adv_resp = handle_plugin_request(
        &make_search_request("milkie", "Adversarial", None),
        &adv_svc,
        &mut state,
    );
    assert_eq!(adv_resp.status, PluginResponseStatus::Ok);
    let adv_item = &adv_resp.data.unwrap()["items"][0];
    assert_eq!(
        adv_item["torrent_id"].as_str().unwrap().chars().count(),
        128
    );
    assert_eq!(
        adv_item["published_at"].as_str().unwrap().chars().count(),
        64
    );
    assert_eq!(adv_item["category"].as_str().unwrap().chars().count(), 128);
    assert_eq!(adv_item["size_bytes"], 1_099_511_627_776_u64);
    let details_url = adv_item["details_url"].as_str().unwrap();
    assert!(details_url.starts_with("https://milkie.cc/browse/..%2Fevil%26extra%3D1"));
    assert!(!details_url.contains("/evil"));

    // 2. Negative API error code (-1) is rejected rather than silently returning 0 items.
    let neg_code = MockTransport::with_json(
        200,
        &json!({ "code": -1, "message": "upstream failure", "data": [] }),
    );
    let neg_svc = PtAdapterService::new(neg_code, AdapterServiceConfig::default());
    let neg_resp = handle_plugin_request(
        &make_search_request("mteam", "NegativeCode", None),
        &neg_svc,
        &mut state,
    );
    assert_eq!(neg_resp.status, PluginResponseStatus::Error);
    assert_eq!(
        neg_resp.error.as_ref().unwrap().code,
        PluginErrorCode::InvalidResponse
    );
}

#[test]
fn runtime_sites_v1_override_drives_endpoints_headers_and_category_map() {
    let mut catalog: Value = serde_json::from_str(BUNDLED_SITES_V1_JSON).unwrap();
    let mteam = catalog["sites"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["site_id"] == "mteam")
        .expect("mteam entry exists");
    mteam["endpoints"]["search_path"] = json!("/api/v2/torrent/custom-search");
    mteam["headers"]["X-Custom-Client"] = json!("LanDrive-Test");
    mteam["category_map"]["movie"] = json!("uhd_movies");

    let custom_registry = Arc::new(
        SiteRegistry::from_override_json_str(&catalog.to_string())
            .expect("valid overridden catalog"),
    );

    let transport = MockTransport::with_json(
        200,
        &json!({
            "code": "0",
            "data": {
                "data": [{
                    "id": "555001",
                    "name": "Override.Film.2026.2160p",
                    "size": 10_737_418_240_u64,
                    "status": { "seeders": 12, "leechers": 1, "discount": "FREE" }
                }]
            }
        }),
    );
    let mut state = MemorySealedState::default();
    seed_slot(&mut state, "mteam", &json!({ "api_key": "mt-override" }));

    let service = PtAdapterService::with_registry(
        transport.clone(),
        Arc::new(SiteRateLimiterRegistry::default()),
        AdapterServiceConfig::default(),
        custom_registry,
    );
    let mut req = make_search_request("mteam", "Override", None);
    req.payload["media_type"] = json!("movie");
    let resp = handle_plugin_request(&req, &service, &mut state);

    assert_eq!(resp.status, PluginResponseStatus::Ok);
    let recorded = transport.recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].host, "api.m-team.cc");
    assert_eq!(recorded[0].path_and_query, "/api/v2/torrent/custom-search");
    assert_eq!(
        recorded[0]
            .headers
            .get("X-Custom-Client")
            .map(String::as_str),
        Some("LanDrive-Test")
    );
    let body: Value = serde_json::from_slice(recorded[0].body.as_ref().unwrap()).unwrap();
    assert_eq!(body["mode"], "uhd_movies");
}

#[test]
fn runtime_override_cannot_exfiltrate_credentials_to_unapproved_or_cross_site_hosts() {
    let mut state = MemorySealedState::default();
    seed_slot(&mut state, "mteam", &json!({ "api_key": "mt-secret-key" }));

    for bad_host in [
        "https://attacker.example.com",
        "https://zhuque.in",
        "https://api.m-team.io",
    ] {
        let mut catalog: Value = serde_json::from_str(BUNDLED_SITES_V1_JSON).unwrap();
        let mteam = catalog["sites"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["site_id"] == "mteam")
            .unwrap();
        mteam["api_base_url"] = json!(bad_host);
        let raw = catalog.to_string();

        // 1. Runtime override parser rejects unapproved / cross-site host fail-closed.
        assert!(
            SiteRegistry::from_override_json_str(&raw).is_err(),
            "from_override_json_str must reject {bad_host}"
        );

        // 2. Even if a raw SiteRegistry is constructed directly and injected into PtAdapterService,
        //    AdapterContext::send_request enforces static per-site manifest egress allowlist
        //    before touching the transport (zero credential exfiltration).
        let raw_reg = Arc::new(SiteRegistry::from_json_str(&raw).unwrap());
        let transport = MockTransport::with_json(200, &json!({ "code": "0", "data": [] }));
        let service = PtAdapterService::with_registry(
            transport.clone(),
            Arc::new(SiteRateLimiterRegistry::default()),
            AdapterServiceConfig::default(),
            raw_reg,
        );
        let resp = handle_plugin_request(
            &make_search_request("mteam", "ExfilAttempt", None),
            &service,
            &mut state,
        );
        assert_eq!(resp.status, PluginResponseStatus::Error);
        assert_eq!(
            resp.error.as_ref().unwrap().code,
            PluginErrorCode::InvalidInput
        );
        assert!(
            transport.recorded().is_empty(),
            "transport must never be invoked for unapproved host {bad_host}"
        );
    }
}

#[test]
fn sites_v1_json_matches_bundled_copy_and_package_schema_enums() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let disk_sites =
        std::fs::read_to_string(manifest_dir.join("../../plugins/pt-api-adapters/sites.v1.json"))
            .expect("sites.v1.json exists on disk");
    assert_eq!(disk_sites, BUNDLED_SITES_V1_JSON);

    let reg = SiteRegistry::bundled();
    for (plugin_id, pkg_dir) in [
        (PLUGIN_ID, "../../plugins/pt-api-adapters"),
        (PLUGIN_EXT_ID, "../../plugins/pt-api-adapters-ext"),
    ] {
        let expected_ids: Vec<String> = reg
            .package_site_ids(plugin_id)
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();

        let cfg_raw = std::fs::read_to_string(
            manifest_dir
                .join(pkg_dir)
                .join("schemas/config.schema.json"),
        )
        .expect("config.schema.json exists");
        let cfg_doc: Value = serde_json::from_str(&cfg_raw).unwrap();
        let cfg_enum: Vec<String> = cfg_doc["properties"]["enabled_site_ids"]["items"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(cfg_enum, expected_ids);

        let in_raw = std::fs::read_to_string(
            manifest_dir
                .join(pkg_dir)
                .join("schemas/subscription-backend.input.schema.json"),
        )
        .expect("input schema exists");
        let in_doc: Value = serde_json::from_str(&in_raw).unwrap();
        let in_enum: Vec<String> = in_doc["properties"]["site_id"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(in_enum, expected_ids);
    }
}

#[path = "cases/adversarial.rs"]
mod adversarial;

//! Black-box tests for command-line handling and length-prefixed host input.

use landrive_plugin_pt_api_adapters::registry::package_site_ids;
use landrive_plugin_pt_api_adapters::rpc::contract::{
    MAX_HOST_INPUT_BYTES, PLUGIN_EXT_ID, PLUGIN_ID, SUBSCRIPTION_BACKEND_CONTRACT,
};
use landrive_plugin_pt_api_adapters::rpc::{read_frame, write_frame};
use serde_json::{Value, json};
use std::io::{Cursor, Write};
use std::process::{Command, Output, Stdio};

fn plugin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_landrive-plugin-pt-api-adapters"));
    cmd.env_remove("LANDRIVE_PLUGIN_ID")
        .env_remove("LANDRIVE_PT_SITES_PATH");
    cmd
}

fn invoke(cmd: &mut Command, bytes: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    child.wait_with_output().unwrap()
}

fn assert_rejected(output: &Output) {
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("private-marker"));
    assert!(!stderr.contains("panicked"));
}

#[test]
fn rejects_unknown_arguments_and_malformed_frames_without_echoing_input() {
    for args in [
        vec!["--cli", "private-marker"],
        vec!["--health", "private-marker"],
        vec!["private-marker"],
    ] {
        assert_rejected(&plugin().args(args).output().unwrap());
    }
    assert_rejected(
        &plugin()
            .env("LANDRIVE_PLUGIN_ID", "private-marker")
            .arg("--health")
            .output()
            .unwrap(),
    );
    for size in [
        0,
        4,
        u32::try_from(MAX_HOST_INPUT_BYTES).unwrap() + 1,
        u32::MAX,
    ] {
        assert_rejected(&invoke(&mut plugin(), &size.to_be_bytes()));
    }
    for payload in [
        b"\xff\xfe".as_slice(),
        br#"{"frame_type":"private-marker"}"#,
        br#"{"frame_type":"health_check","invocation_id":"id","private-marker":true}"#,
        br#"{"frame_type":"sealed_state_response","call_id":1,"outcome":null}"#,
    ] {
        let mut wire = Vec::new();
        write_frame(&mut wire, payload).unwrap();
        assert_rejected(&invoke(&mut plugin(), &wire));
    }
}

#[cfg(unix)]
#[test]
fn non_unicode_arguments_do_not_panic() {
    use std::os::unix::ffi::OsStrExt;
    let bad = std::ffi::OsStr::from_bytes(b"\xff");
    assert_rejected(&plugin().arg("--cli").arg(bad).output().unwrap());
}

#[test]
fn host_package_selection_limits_discovery_and_precedes_slot_reads() {
    for (package, other) in [(PLUGIN_ID, PLUGIN_EXT_ID), (PLUGIN_EXT_ID, PLUGIN_ID)] {
        let output = plugin()
            .env("LANDRIVE_PLUGIN_ID", package)
            .args(["--cli", "list-adapters"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let list: Value = serde_json::from_slice(&output.stdout).unwrap();
        let ids: Vec<_> = list["data"]["adapters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["site_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, package_site_ids(package));

        let request = json!({
            "frame_type":"plugin_request",
            "request": {
                "contract_version": SUBSCRIPTION_BACKEND_CONTRACT,
                "invocation_id":"scope", "operation":"search", "locale":"en-US", "deadline_ms":5000,
                "payload":{"site_id":package_site_ids(other)[0], "keyword":"sample"}
            }
        });
        let mut wire = Vec::new();
        write_frame(&mut wire, &serde_json::to_vec(&request).unwrap()).unwrap();
        let response = invoke(plugin().env("LANDRIVE_PLUGIN_ID", package), &wire);
        assert!(response.status.success());
        let frame: Value =
            serde_json::from_slice(&read_frame(&mut Cursor::new(response.stdout)).unwrap())
                .unwrap();
        assert_eq!(frame["frame_type"], "plugin_response");
        assert_eq!(frame["response"]["error"]["code"], "not_found");
    }
}

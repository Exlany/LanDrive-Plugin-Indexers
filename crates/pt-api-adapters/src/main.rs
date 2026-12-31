//! Default `stdio-framed-jsonrpc-v1` managed-native-process entrypoint plus stateless `--health`
//! and `--cli` self-check subcommands.
//!
//! Credentials are NEVER accepted via CLI arguments or persisted to local disk; they are read
//! strictly on demand from the `LanDrive` host over `stdio` `sealed_state` callbacks.

use landrive_plugin_pt_api_adapters::pacing::SiteRateLimiterRegistry;
use landrive_plugin_pt_api_adapters::registry::{SiteRegistry, init_active_site_registry};
use landrive_plugin_pt_api_adapters::rpc::contract::{
    PluginOperation, PluginRequest, PluginResponseStatus, SUBSCRIPTION_BACKEND_CONTRACT,
};
use landrive_plugin_pt_api_adapters::sealed_state::MemorySealedState;
use landrive_plugin_pt_api_adapters::transport::{HttpTransport, RustlsHttpsTransport};
use landrive_plugin_pt_api_adapters::{
    AdapterServiceConfig, PtAdapterService, handle_plugin_request, handle_stdio_exchange,
};
use serde_json::{Value, json};
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Arc;

fn main() -> ExitCode {
    // Arguments, catalog parse errors and untrusted frames can contain private data.
    let args: Vec<_> = std::env::args_os().skip(1).take(3).collect();
    let result = if SiteRegistry::load_default_or_env()
        .and_then(init_active_site_registry)
        .is_err()
    {
        Err("failed loading declarative sites catalog")
    } else {
        match args.as_slice() {
            [] => run_stdio_rpc().map_err(|_| "plugin stdio RPC failed"),
            [flag] if flag == "--health" => run_cli("health").map_err(|_| "health check failed"),
            [flag] if flag == "--cli" => run_cli("help").map_err(|_| "failed to write help"),
            [flag, cmd] if flag == "--cli" => {
                run_cli(cmd.to_str().unwrap_or_default()).map_err(|_| "CLI request failed")
            }
            _ => Err("invalid arguments"),
        }
    };
    if let Err(message) = result {
        let _ = writeln!(io::stderr(), "{message}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run_stdio_rpc() -> Result<(), Box<dyn std::error::Error>> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let transport: Arc<dyn HttpTransport> = Arc::new(RustlsHttpsTransport);
    let rate_limiter = Arc::new(SiteRateLimiterRegistry::default());
    handle_stdio_exchange(&mut reader, &mut writer, transport, rate_limiter)
}

fn run_cli(cmd: &str) -> Result<(), Box<dyn std::error::Error>> {
    let transport: Arc<dyn HttpTransport> = Arc::new(RustlsHttpsTransport);
    let service = PtAdapterService::new(transport, AdapterServiceConfig::default());
    match cmd {
        "health" => {
            let req = cli_req("cli-health", PluginOperation::HealthCheck, json!({}));
            dispatch_cli_request(&service, &req)
        }
        "list-adapters" => {
            let req = cli_req(
                "cli-list-adapters",
                PluginOperation::ListAdapters,
                json!({}),
            );
            dispatch_cli_request(&service, &req)
        }
        "help" | "--help" | "-h" => {
            print_usage(io::stdout())?;
            Ok(())
        }
        _ => {
            print_usage(io::stderr())?;
            Err("unknown CLI command".into())
        }
    }
}

fn cli_req(invocation_id: &str, operation: PluginOperation, payload: Value) -> PluginRequest {
    PluginRequest {
        contract_version: SUBSCRIPTION_BACKEND_CONTRACT.to_owned(),
        invocation_id: invocation_id.to_owned(),
        operation,
        locale: "en-US".to_owned(),
        deadline_ms: 15_000,
        config: None,
        payload,
    }
}

fn dispatch_cli_request(
    service: &PtAdapterService,
    req: &PluginRequest,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut st = MemorySealedState::default();
    let resp = handle_plugin_request(req, service, &mut st);
    writeln!(io::stdout(), "{}", serde_json::to_string_pretty(&resp)?)?;
    if resp.status == PluginResponseStatus::Error {
        return Err(resp
            .error
            .map_or_else(|| "plugin request failed".to_owned(), |e| e.message)
            .into());
    }
    Ok(())
}

fn print_usage<W: Write>(mut out: W) -> io::Result<()> {
    writeln!(
        out,
        "Usage:\n  landrive-plugin-pt-api-adapters                  # stdio-framed-jsonrpc-v1 host mode\n  landrive-plugin-pt-api-adapters --health         # stateless readiness report\n  landrive-plugin-pt-api-adapters --cli list-adapters"
    )
}

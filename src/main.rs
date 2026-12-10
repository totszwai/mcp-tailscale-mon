//! mcp-tailscale-mon: a stdio MCP server that detects, reports and starts Tailscale.

mod config;
mod tailscale;

use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    schemars, tool, tool_router,
};
use serde::Deserialize;

use tailscale::{Monitor, RealRunner};

#[derive(Clone)]
struct Server {
    monitor: std::sync::Arc<Monitor<RealRunner>>,
    tool_router: ToolRouter<Self>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ServeParams {
    /// Local port to publish, for example 4317. Not needed when `off` is true unless you want to name the port.
    port: Option<u16>,
    /// Set true to turn off the serve listener this server created.
    #[serde(default)]
    off: bool,
}

fn json<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|e| format!("serialization error: {e}"))
}

#[tool_router]
impl Server {
    fn from_arc(monitor: std::sync::Arc<Monitor<RealRunner>>) -> Self {
        Self {
            monitor,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        name = "tailscale_status",
        description = "Report whether Tailscale is installed, where its CLI is, its version, the backend state, and this device's tailnet name and IPs."
    )]
    async fn tailscale_status(&self) -> String {
        json(&self.monitor.status().await)
    }

    #[tool(
        name = "tailscale_start",
        description = "Start Tailscale if it is installed but not running or not connected (starts the service or app, then runs `tailscale up`). If a login or administrator rights are needed, says so instead of waiting."
    )]
    async fn tailscale_start(&self) -> String {
        json(&self.monitor.start().await)
    }

    #[tool(
        name = "tailscale_serve",
        description = "Publish http://127.0.0.1:<port> on the tailnet with `tailscale serve --bg` (tailnet only, never Funnel) and return the tailnet HTTPS URL. Set off=true to turn off a serve listener this server created."
    )]
    async fn tailscale_serve(&self, Parameters(p): Parameters<ServeParams>) -> String {
        match (p.off, p.port) {
            (true, Some(port)) => json(&self.monitor.serve_off(port).await),
            (true, None) => json(&self.monitor.serve_off_all().await),
            (false, Some(port)) => json(&self.monitor.serve(port).await),
            (false, None) => "{\"ok\": false, \"message\": \"port is required\"}".to_string(),
        }
    }

    #[tool(
        name = "tailscale_serve_status",
        description = "Show the current `tailscale serve` config: the tailnet URL, the local proxy target, and whether Funnel (public internet) is on."
    )]
    async fn tailscale_serve_status(&self) -> String {
        json(&self.monitor.serve_status().await)
    }
}

#[rmcp::tool_handler(router = self.tool_router)]
impl ServerHandler for Server {
    fn get_info(&self) -> rmcp::model::ServerConfig {
        rmcp::model::ServerConfig::new(
            rmcp::model::ServerCapabilities::builder()
                .enable_tools()
                .build(),
        )
        .with_server_info(rmcp::model::Implementation::new(
            "mcp-tailscale-mon",
            env!("CARGO_PKG_VERSION"),
        ))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = config::load();
    let monitor = std::sync::Arc::new(Monitor::new(RealRunner, cfg.path.clone()));
    if cfg.autostart {
        // In the background so a slow Tailscale start never delays the MCP handshake.
        let m = monitor.clone();
        tokio::spawn(async move {
            let report = m.start().await;
            eprintln!("mcp-tailscale-mon: autostart: {}", report.message);
            for step in &report.steps {
                eprintln!("mcp-tailscale-mon: autostart step: {step}");
            }
        });
    }
    let server = Server::from_arc(monitor)
        .serve(rmcp::transport::stdio())
        .await?;
    server.waiting().await?;
    Ok(())
}

//! Tailscale CLI detection, status parsing, starting, and `tailscale serve` publishing.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

pub const TIMEOUT: Duration = Duration::from_secs(15);
const UP_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Default)]
pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn combined(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
            .trim()
            .to_string()
    }
    fn ok(&self) -> bool {
        self.code == 0
    }
}

/// Runs a program with a timeout. Trait so tests can script responses.
pub trait Runner: Send + Sync {
    fn run(
        &self,
        program: &Path,
        args: &[String],
    ) -> impl std::future::Future<Output = Result<Output, String>> + Send;
}

pub struct RealRunner;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn command(program: &Path) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(program);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

impl Runner for RealRunner {
    async fn run(&self, program: &Path, args: &[String]) -> Result<Output, String> {
        let child = command(program)
            .args(args)
            .spawn()
            .map_err(|e| format!("could not run {}: {e}", program.display()))?;
        match tokio::time::timeout(TIMEOUT + UP_TIMEOUT, child.wait_with_output()).await {
            Ok(Ok(out)) => Ok(Output {
                code: out.status.code().unwrap_or(1),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            }),
            Ok(Err(e)) => Err(format!("{} failed: {e}", program.display())),
            Err(_) => Err(format!(
                "{} {} timed out",
                program.display(),
                args.join(" ")
            )),
        }
    }
}

// ---------- detection ----------

fn cli_names() -> &'static [&'static str] {
    if cfg!(windows) {
        &["tailscale.exe"]
    } else if cfg!(target_os = "macos") {
        &["Tailscale", "tailscale"]
    } else {
        &["tailscale"]
    }
}

/// OS default install locations, in check order.
pub fn os_defaults() -> Vec<PathBuf> {
    if cfg!(windows) {
        vec![
            PathBuf::from(r"C:\Program Files\Tailscale\tailscale.exe"),
            PathBuf::from(r"C:\Program Files (x86)\Tailscale\tailscale.exe"),
        ]
    } else if cfg!(target_os = "macos") {
        vec![PathBuf::from(
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        )]
    } else {
        vec![
            PathBuf::from("/usr/bin/tailscale"),
            PathBuf::from("/usr/local/bin/tailscale"),
        ]
    }
}

/// A configured path may be the CLI itself or the folder that contains it.
fn as_cli(path: &Path) -> Option<PathBuf> {
    if path.is_file() {
        return Some(path.to_path_buf());
    }
    if path.is_dir() {
        return cli_names()
            .iter()
            .map(|n| path.join(n))
            .find(|p| p.is_file());
    }
    None
}

fn on_path(path_var: &OsStr) -> Option<PathBuf> {
    std::env::split_paths(path_var)
        .filter(|d| !d.as_os_str().is_empty())
        .flat_map(|d| cli_names().iter().map(move |n| d.join(n)))
        .find(|p| p.is_file())
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Detection {
    pub installed: bool,
    pub path: Option<PathBuf>,
    /// Where it was found: `configured`, `PATH`, `default`, or none.
    pub found_via: Option<&'static str>,
    /// Set when a configured path was given but no CLI is there.
    pub configured_path_missing: Option<PathBuf>,
}

/// Configured path, then PATH, then OS defaults.
pub fn detect(
    configured: Option<&Path>,
    path_var: Option<&OsString>,
    defaults: &[PathBuf],
) -> Detection {
    let mut missing = None;
    if let Some(c) = configured {
        if let Some(p) = as_cli(c) {
            return Detection {
                installed: true,
                path: Some(p),
                found_via: Some("configured"),
                configured_path_missing: None,
            };
        }
        missing = Some(c.to_path_buf());
    }
    let found = path_var
        .and_then(|p| on_path(p))
        .map(|p| (p, "PATH"))
        .or_else(|| {
            defaults
                .iter()
                .find(|p| p.is_file())
                .map(|p| (p.clone(), "default"))
        });
    match found {
        Some((p, via)) => Detection {
            installed: true,
            path: Some(p),
            found_via: Some(via),
            configured_path_missing: missing,
        },
        None => Detection {
            installed: false,
            path: None,
            found_via: None,
            configured_path_missing: missing,
        },
    }
}

// ---------- status parsing ----------

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct NodeStatus {
    /// `Running`, `Stopped`, `NeedsLogin`, `NeedsMachineAuth`, `Starting`, `NoState`.
    pub backend_state: Option<String>,
    /// This device's tailnet name (MagicDNS), without the trailing dot.
    pub tailnet_name: Option<String>,
    pub ips: Vec<String>,
    /// Login URL when Tailscale wants the user to log in.
    pub auth_url: Option<String>,
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn non_empty(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Parse `tailscale status --json`. Returns None when the text is not JSON.
pub fn parse_status(text: &str) -> Option<NodeStatus> {
    let v: Value = serde_json::from_str(text.trim()).ok()?;
    let me = v.get("Self");
    let mut ips = strings(v.get("TailscaleIPs"));
    if ips.is_empty() {
        ips = strings(me.and_then(|s| s.get("TailscaleIPs")));
    }
    Some(NodeStatus {
        backend_state: non_empty(v.get("BackendState")),
        tailnet_name: non_empty(me.and_then(|s| s.get("DNSName")))
            .map(|n| n.trim_end_matches('.').to_string())
            .filter(|n| !n.is_empty()),
        ips,
        auth_url: non_empty(v.get("AuthURL")),
    })
}

/// First line of `tailscale version`.
pub fn parse_version(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ServeStatus {
    /// Origin, for example `https://my-pc.tailnet.ts.net`.
    pub url: Option<String>,
    /// True when Funnel (public internet) is enabled.
    pub funnel: bool,
    /// Local proxy target, for example `http://127.0.0.1:4317`.
    pub proxy: Option<String>,
}

fn https_origin(host_and_port: &str) -> String {
    match host_and_port.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            if port == "443" {
                format!("https://{host}")
            } else {
                format!("https://{host}:{port}")
            }
        }
        _ => format!("https://{host_and_port}"),
    }
}

fn parse_serve_json(v: &Value) -> ServeStatus {
    let mut out = ServeStatus::default();
    if let Some(web) = v.get("Web").and_then(Value::as_object) {
        for (key, site) in web {
            out.url = Some(https_origin(key));
            if let Some(handlers) = site.get("Handlers").and_then(Value::as_object) {
                for h in handlers.values() {
                    if let Some(p) = h.get("Proxy").and_then(Value::as_str) {
                        out.proxy = Some(p.to_string());
                    }
                }
            }
        }
    }
    out.funnel = v
        .get("AllowFunnel")
        .and_then(Value::as_object)
        .is_some_and(|m| m.values().any(|b| b.as_bool() == Some(true)));
    out
}

/// Read `tailscale serve status` text, or JSON from `tailscale serve status --json`.
pub fn parse_serve_status(text: &str) -> ServeStatus {
    let trimmed = text.trim();
    if trimmed.starts_with('{')
        && let Ok(v) = serde_json::from_str::<Value>(trimmed)
    {
        return parse_serve_json(&v);
    }
    let url = find_https_url(text);
    let proxy = text
        .to_ascii_lowercase()
        .find("proxy ")
        .and_then(|i| text[i + 6..].split_whitespace().next())
        .filter(|p| p.starts_with("http://127.0.0.1:") || p.starts_with("https://127.0.0.1:"))
        .map(str::to_string);
    ServeStatus {
        url,
        funnel: text.to_ascii_lowercase().contains("funnel on"),
        proxy,
    }
}

fn find_https_url(text: &str) -> Option<String> {
    let i = text.find("https://")?;
    let rest = &text[i..];
    let end = rest
        .char_indices()
        .find(|(j, c)| {
            *j >= "https://".len() && !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        })
        .map(|(j, _)| j)
        .unwrap_or(rest.len());
    Some(rest[..end].trim_end_matches(':').to_string())
}

fn login_url(text: &str) -> Option<String> {
    let i = text.find("https://login.tailscale.com/")?;
    let rest = &text[i..];
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

pub fn serve_args(port: u16, with_yes: bool) -> Vec<String> {
    let mut args = vec!["serve".to_string(), "--bg".to_string()];
    if with_yes {
        args.push("--yes".to_string());
    }
    args.push(port.to_string());
    args
}

fn s(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| a.to_string()).collect()
}

// ---------- the monitor ----------

#[derive(Debug, Clone, Serialize)]
pub struct StatusReport {
    pub installed: bool,
    pub path: Option<PathBuf>,
    pub found_via: Option<&'static str>,
    pub version: Option<String>,
    /// Backend state, or `not running` when the CLI cannot reach the Tailscale service.
    pub backend_state: Option<String>,
    pub connected: bool,
    pub tailnet_name: Option<String>,
    pub ips: Vec<String>,
    pub auth_url: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StartReport {
    pub ok: bool,
    /// True when something needs the user: login, device approval, or admin rights.
    pub needs_user: bool,
    pub auth_url: Option<String>,
    pub status: StatusReport,
    pub steps: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServeReport {
    pub ok: bool,
    pub url: Option<String>,
    pub proxy: Option<String>,
    pub funnel: bool,
    pub message: String,
}

pub struct Monitor<R: Runner> {
    pub runner: R,
    pub configured: Option<PathBuf>,
    /// Serve ports this process published, so `off` leaves a serve config it did not create.
    owned_serve: Mutex<Vec<u16>>,
}

const NOT_INSTALLED: &str = "Tailscale is not installed (the tailscale command was not found). Install it from https://tailscale.com/download, or set TAILSCALE_PATH / path in config.toml.";

fn daemon_unreachable(out: &Output) -> bool {
    let t = out.combined().to_ascii_lowercase();
    t.contains("failed to connect to local tailscale")
        || t.contains("is tailscaled running")
        || t.contains("cannot connect to tailscaled")
}

impl<R: Runner> Monitor<R> {
    pub fn new(runner: R, configured: Option<PathBuf>) -> Self {
        Self {
            runner,
            configured,
            owned_serve: Mutex::new(Vec::new()),
        }
    }

    pub fn detect(&self) -> Detection {
        detect(
            self.configured.as_deref(),
            std::env::var_os("PATH").as_ref(),
            &os_defaults(),
        )
    }

    async fn ts(&self, bin: &Path, args: &[String]) -> Result<Output, String> {
        self.runner.run(bin, args).await
    }

    pub async fn status(&self) -> StatusReport {
        let det = self.detect();
        let Some(bin) = det.path.clone() else {
            let mut message = NOT_INSTALLED.to_string();
            if let Some(c) = &det.configured_path_missing {
                message = format!(
                    "The configured Tailscale path {} has no tailscale CLI. {message}",
                    c.display()
                );
            }
            return StatusReport {
                installed: false,
                path: None,
                found_via: None,
                version: None,
                backend_state: None,
                connected: false,
                tailnet_name: None,
                ips: vec![],
                auth_url: None,
                message,
            };
        };

        let version = self
            .ts(&bin, &s(&["version"]))
            .await
            .ok()
            .and_then(|o| parse_version(&o.stdout));
        let mut report = StatusReport {
            installed: true,
            path: Some(bin.clone()),
            found_via: det.found_via,
            version,
            backend_state: None,
            connected: false,
            tailnet_name: None,
            ips: vec![],
            auth_url: None,
            message: String::new(),
        };
        if let Some(c) = &det.configured_path_missing {
            report.message = format!(
                "Configured Tailscale path {} was not found; using {}. ",
                c.display(),
                bin.display()
            );
        }

        match self.ts(&bin, &s(&["status", "--json"])).await {
            Ok(out) => {
                if let Some(node) = parse_status(&out.stdout) {
                    report.connected = node.backend_state.as_deref() == Some("Running");
                    report.backend_state = node.backend_state;
                    report.tailnet_name = node.tailnet_name;
                    report.ips = node.ips;
                    report.auth_url = node.auth_url;
                    report.message.push_str(&state_message(
                        report.backend_state.as_deref(),
                        report.connected,
                    ));
                } else if daemon_unreachable(&out) {
                    report.backend_state = Some("not running".into());
                    report
                        .message
                        .push_str("Tailscale is installed but its service is not running.");
                } else {
                    report.message.push_str(&format!(
                        "`tailscale status --json` failed: {}",
                        out.combined()
                    ));
                }
            }
            Err(e) => report.message.push_str(&e),
        }
        report
    }

    /// Start the Tailscale service/app if needed, then `tailscale up`.
    pub async fn start(&self) -> StartReport {
        let mut steps = Vec::new();
        let mut status = self.status().await;
        let Some(bin) = status.path.clone() else {
            return StartReport {
                ok: false,
                needs_user: true,
                auth_url: None,
                message: status.message.clone(),
                status,
                steps,
            };
        };
        if status.connected {
            return StartReport {
                ok: true,
                needs_user: false,
                auth_url: None,
                message: "Tailscale is already running and connected.".into(),
                status,
                steps,
            };
        }

        if status.backend_state.as_deref() == Some("not running") || status.backend_state.is_none()
        {
            steps.extend(self.start_service(&bin).await);
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                status = self.status().await;
                if status.backend_state.as_deref() != Some("not running")
                    && status.backend_state.is_some()
                {
                    break;
                }
            }
            if status.backend_state.as_deref() == Some("not running") {
                let needs_admin = steps.iter().any(|s| {
                    let l = s.to_ascii_lowercase();
                    l.contains("access is denied")
                        || l.contains("permission denied")
                        || l.contains("interactive authentication required")
                });
                return StartReport {
                    ok: false,
                    needs_user: true,
                    auth_url: None,
                    message: if needs_admin {
                        "Could not start the Tailscale service: it needs administrator rights. Start Tailscale yourself (or run this as admin).".into()
                    } else {
                        "The Tailscale service did not start within 10 seconds.".into()
                    },
                    status,
                    steps,
                };
            }
        }

        match status.backend_state.as_deref() {
            Some("NeedsLogin") => {
                // Ask the CLI for the login URL, but bound it so it cannot hang.
                let out = self
                    .ts(&bin, &s(&["up", "--timeout=10s"]))
                    .await
                    .unwrap_or_default();
                let url = status
                    .auth_url
                    .clone()
                    .or_else(|| login_url(&out.combined()));
                steps.push(format!("`tailscale up`: {}", out.combined()));
                status = self.status().await;
                if status.connected {
                    return connected_report(status, steps);
                }
                return StartReport {
                    ok: false,
                    needs_user: true,
                    message: match &url {
                        Some(u) => format!("Tailscale needs you to log in: {u}"),
                        None => "Tailscale needs you to log in. Run `tailscale up` to get the login link.".into(),
                    },
                    auth_url: url,
                    status,
                    steps,
                };
            }
            Some("NeedsMachineAuth") => {
                return StartReport {
                    ok: false,
                    needs_user: true,
                    auth_url: None,
                    message: "This device is waiting for approval in the Tailscale admin console."
                        .into(),
                    status,
                    steps,
                };
            }
            _ => {}
        }

        let out = self
            .ts(&bin, &s(&["up", "--timeout=20s"]))
            .await
            .unwrap_or_else(|e| Output {
                code: 1,
                stderr: e,
                stdout: String::new(),
            });
        steps.push(format!("`tailscale up`: {}", out.combined()));
        let url = login_url(&out.combined());
        status = self.status().await;
        if status.connected {
            return connected_report(status, steps);
        }
        let output = out.combined();
        let text = format!("{output} {}", status.backend_state.as_deref().unwrap_or(""))
            .to_ascii_lowercase();
        let denied = text.contains("access denied")
            || text.contains("permission denied")
            || text.contains("operation not permitted");
        StartReport {
            ok: false,
            needs_user: url.is_some()
                || denied
                || status.backend_state.as_deref() == Some("NeedsLogin"),
            message: if let Some(u) = &url {
                format!("Tailscale needs you to log in: {u}")
            } else if denied {
                "`tailscale up` needs administrator rights on this machine.".into()
            } else {
                let mut m = format!(
                    "`tailscale up` did not connect (backend state: {}).",
                    status.backend_state.as_deref().unwrap_or("unknown")
                );
                if !output.is_empty() {
                    m.push_str(&format!(" Output: {output}"));
                }
                if let Some(h) = start_hint(&text, status.backend_state.as_deref()) {
                    m.push_str(&format!(" Hint: {h}"));
                }
                m
            },
            auth_url: url.or(status.auth_url.clone()),
            status,
            steps,
        }
    }

    /// Start the OS service (Windows service / systemd) or the GUI app.
    async fn start_service(&self, bin: &Path) -> Vec<String> {
        let mut steps = Vec::new();
        if cfg!(windows) {
            let out = self
                .runner
                .run(Path::new("sc.exe"), &s(&["start", "Tailscale"]))
                .await;
            steps.push(format!("`sc start Tailscale`: {}", describe(out)));
            // Fall back to the tray app only when the service did not start.
            let app = bin.with_file_name("tailscale-ipn.exe");
            let service_ok = steps.last().is_some_and(|s| {
                let l = s.to_ascii_lowercase();
                l.ends_with(": ok") || l.contains("already")
            });
            if !service_ok && app.is_file() {
                steps.push(match spawn_detached(&app) {
                    Ok(()) => format!("launched {}", app.display()),
                    Err(e) => format!("could not launch {}: {e}", app.display()),
                });
            }
        } else if cfg!(target_os = "macos") {
            let out = self
                .runner
                .run(Path::new("open"), &s(&["-g", "-a", "Tailscale"]))
                .await;
            steps.push(format!("`open -a Tailscale`: {}", describe(out)));
        } else {
            let out = self
                .runner
                .run(Path::new("systemctl"), &s(&["start", "tailscaled"]))
                .await;
            steps.push(format!("`systemctl start tailscaled`: {}", describe(out)));
        }
        steps
    }

    pub async fn serve_status(&self) -> ServeReport {
        let det = self.detect();
        let Some(bin) = det.path else {
            return ServeReport {
                ok: false,
                url: None,
                proxy: None,
                funnel: false,
                message: NOT_INSTALLED.into(),
            };
        };
        match self.ts(&bin, &s(&["serve", "status"])).await {
            Ok(out) => {
                let st = parse_serve_status(&out.combined());
                ServeReport {
                    ok: out.ok(),
                    message: if st.url.is_some() {
                        "Tailscale serve is configured.".into()
                    } else {
                        format!("No serve config. {}", out.combined())
                            .trim()
                            .to_string()
                    },
                    url: st.url,
                    proxy: st.proxy,
                    funnel: st.funnel,
                }
            }
            Err(e) => ServeReport {
                ok: false,
                url: None,
                proxy: None,
                funnel: false,
                message: e,
            },
        }
    }

    /// Publish `http://127.0.0.1:port` on the tailnet with `tailscale serve --bg` (never Funnel).
    pub async fn serve(&self, port: u16) -> ServeReport {
        let fail = |message: String| ServeReport {
            ok: false,
            url: None,
            proxy: None,
            funnel: false,
            message,
        };
        let det = self.detect();
        let Some(bin) = det.path else {
            return fail(NOT_INSTALLED.into());
        };
        let version = match self.ts(&bin, &s(&["version"])).await {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        if !version.ok() {
            return fail(format!(
                "`tailscale version` failed.\n{}",
                version.combined()
            ));
        }
        let before = match self.ts(&bin, &s(&["serve", "status"])).await {
            Ok(o) if o.ok() => parse_serve_status(&o.combined()),
            _ => ServeStatus::default(),
        };
        if before.funnel {
            return fail(
                "Refusing to publish: Tailscale Funnel is enabled, which exposes a serve config to the public internet. Run `tailscale funnel off` (or `tailscale serve reset`) and try again.".into(),
            );
        }
        let suffix = format!(":{port}");
        if before.url.is_some()
            && before
                .proxy
                .as_deref()
                .is_some_and(|p| p.ends_with(&suffix))
        {
            return ServeReport {
                ok: true,
                url: before.url,
                proxy: before.proxy,
                funnel: false,
                message: "Tailscale serve was already proxying this port.".into(),
            };
        }

        let mut started = match self.ts(&bin, &serve_args(port, true)).await {
            Ok(o) => o,
            Err(e) => return fail(e),
        };
        let lower = started.combined().to_ascii_lowercase();
        if !started.ok()
            && (lower.contains("unknown flag") || lower.contains("flag provided but not defined"))
        {
            started = match self.ts(&bin, &serve_args(port, false)).await {
                Ok(o) => o,
                Err(e) => return fail(e),
            };
        }
        if !started.ok() {
            return fail(format!(
                "`tailscale serve --bg {port}` failed.\n{}\nLog in with `tailscale up` and enable HTTPS on the tailnet, then try again. This does not use Tailscale Funnel.",
                started.combined()
            ));
        }
        self.owned_serve.lock().unwrap().push(port);

        let status = self
            .ts(&bin, &s(&["serve", "status"]))
            .await
            .map(|o| parse_serve_status(&o.combined()))
            .unwrap_or_default();
        if status.funnel {
            let _ = self.ts(&bin, &s(&["serve", "--https=443", "off"])).await;
            self.owned_serve.lock().unwrap().retain(|p| *p != port);
            return fail(
                "Refusing to leave it published: Tailscale reported Funnel (public internet) after serve started. The HTTPS proxy was turned back off.".into(),
            );
        }
        let mut url = status.url.clone();
        if url.is_none()
            && let Ok(node) = self.ts(&bin, &s(&["status", "--json"])).await
            && let Some(dns) = parse_status(&node.stdout).and_then(|n| n.tailnet_name)
        {
            url = Some(format!("https://{dns}"));
        }
        let Some(url) = url else {
            return fail(
                "Tailscale serve started, but the tailnet URL could not be read. Run `tailscale serve status`.".into(),
            );
        };
        if status
            .proxy
            .as_deref()
            .is_some_and(|p| !p.ends_with(&suffix))
        {
            return fail(format!(
                "Tailscale serve is proxying {}, not 127.0.0.1:{port}.",
                status.proxy.clone().unwrap_or_default()
            ));
        }
        ServeReport {
            ok: true,
            url: Some(url.clone()),
            proxy: status.proxy,
            funnel: false,
            message: format!(
                "Published http://127.0.0.1:{port} on the tailnet at {url} (tailnet only, not the public internet)."
            ),
        }
    }

    /// Turn off the serve listener this process created, whichever port it was for.
    pub async fn serve_off_all(&self) -> ServeReport {
        let port = self.owned_serve.lock().unwrap().first().copied();
        match port {
            Some(port) => self.serve_off(port).await,
            None => {
                let mut st = self.serve_status().await;
                st.message = format!(
                    "This server did not create a serve config, so it was left in place. {}",
                    st.message
                );
                st
            }
        }
    }

    /// Turn off the HTTPS serve listener, only if this process created it.
    pub async fn serve_off(&self, port: u16) -> ServeReport {
        let owned = {
            let mut owned = self.owned_serve.lock().unwrap();
            let had = owned.contains(&port);
            owned.retain(|p| *p != port);
            had
        };
        if !owned {
            let mut st = self.serve_status().await;
            st.message = format!(
                "This server did not create a serve config for port {port}, so it was left in place. {}",
                st.message
            );
            return st;
        }
        let det = self.detect();
        let Some(bin) = det.path else {
            return ServeReport {
                ok: false,
                url: None,
                proxy: None,
                funnel: false,
                message: NOT_INSTALLED.into(),
            };
        };
        match self.ts(&bin, &s(&["serve", "--https=443", "off"])).await {
            Ok(o) => ServeReport {
                ok: o.ok(),
                url: None,
                proxy: None,
                funnel: false,
                message: if o.ok() {
                    "Tailscale serve turned off.".into()
                } else {
                    o.combined()
                },
            },
            Err(e) => ServeReport {
                ok: false,
                url: None,
                proxy: None,
                funnel: false,
                message: e,
            },
        }
    }
}

/// Short advice when Tailscale's output or backend state points at a known cause.
fn start_hint(text: &str, state: Option<&str>) -> Option<&'static str> {
    let mentions_gui = ["tailscale-ipn", "gui", "tray"]
        .iter()
        .any(|k| text.contains(k));
    if state == Some("NeedsLogin") || text.contains("logged out") || text.contains("log in") {
        Some("sign in to Tailscale.")
    } else if cfg!(windows) && (state == Some("NoState") || mentions_gui) {
        Some("start the Tailscale tray app and sign in.")
    } else {
        None
    }
}

fn connected_report(status: StatusReport, steps: Vec<String>) -> StartReport {
    StartReport {
        ok: true,
        needs_user: false,
        auth_url: None,
        message: "Tailscale is running and connected.".into(),
        status,
        steps,
    }
}

fn describe(out: Result<Output, String>) -> String {
    match out {
        Ok(o) if o.ok() && o.combined().is_empty() => "ok".into(),
        Ok(o) => o.combined(),
        Err(e) => e,
    }
}

fn state_message(state: Option<&str>, connected: bool) -> String {
    if connected {
        return "Tailscale is running and connected.".into();
    }
    match state {
        Some("NeedsLogin") => "Tailscale needs you to log in.".into(),
        Some("NeedsMachineAuth") => {
            "This device is waiting for approval in the Tailscale admin console.".into()
        }
        Some("Stopped") => {
            "Tailscale is running but disconnected (`tailscale up` connects it).".into()
        }
        Some(other) => format!("Tailscale backend state: {other}."),
        None => "Tailscale backend state is unknown.".into(),
    }
}

/// Launch a GUI app without waiting for it and without a console window.
fn spawn_detached(app: &Path) -> std::io::Result<()> {
    let mut cmd = std::process::Command::new(app);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn().map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Arc;

    fn exe_name() -> &'static str {
        if cfg!(windows) {
            "tailscale.exe"
        } else {
            "tailscale"
        }
    }

    fn touch(dir: &Path, name: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, "").unwrap();
        p
    }

    #[test]
    fn detection_order_configured_then_path_then_defaults() {
        let tmp = std::env::temp_dir().join(format!("tsmon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let configured = touch(&tmp.join("custom"), exe_name());
        let on_path = touch(&tmp.join("bin"), exe_name());
        let default = touch(&tmp.join("default"), exe_name());
        let path_var: OsString = tmp.join("bin").into_os_string();
        let defaults = vec![default.clone()];

        let d = detect(Some(&configured), Some(&path_var), &defaults);
        assert_eq!(
            (d.path, d.found_via),
            (Some(configured.clone()), Some("configured"))
        );

        // A configured folder that holds the CLI also counts.
        let d = detect(Some(&tmp.join("custom")), Some(&path_var), &defaults);
        assert_eq!(d.path, Some(configured));

        let d = detect(None, Some(&path_var), &defaults);
        assert_eq!((d.path, d.found_via), (Some(on_path), Some("PATH")));

        let empty: OsString = tmp.join("empty").into_os_string();
        let d = detect(None, Some(&empty), &defaults);
        assert_eq!(
            (d.path, d.found_via),
            (Some(default.clone()), Some("default"))
        );

        // A configured path that is wrong is reported, and the search continues.
        let bad = tmp.join("nope/tailscale");
        let d = detect(Some(&bad), Some(&empty), &defaults);
        assert!(d.installed);
        assert_eq!(d.configured_path_missing, Some(bad.clone()));

        let d = detect(Some(&bad), Some(&empty), &[]);
        assert!(!d.installed);
        assert_eq!(d.configured_path_missing, Some(bad));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn os_defaults_include_platform_locations() {
        let d: Vec<String> = os_defaults()
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        if cfg!(windows) {
            assert!(
                d.iter()
                    .any(|p| p == r"C:\Program Files\Tailscale\tailscale.exe")
            );
            assert!(
                d.iter()
                    .any(|p| p == r"C:\Program Files (x86)\Tailscale\tailscale.exe")
            );
        } else if cfg!(target_os = "macos") {
            assert_eq!(d, ["/Applications/Tailscale.app/Contents/MacOS/Tailscale"]);
        } else {
            assert_eq!(d, ["/usr/bin/tailscale", "/usr/local/bin/tailscale"]);
        }
    }

    const RUNNING: &str = r#"{
      "Version": "1.80.0",
      "BackendState": "Running",
      "AuthURL": "",
      "TailscaleIPs": ["100.101.102.103", "fd7a:115c:a1e0::1"],
      "Self": {"DNSName": "desktop.tailnet.ts.net.", "HostName": "desktop"}
    }"#;

    #[test]
    fn parses_running_status() {
        let s = parse_status(RUNNING).unwrap();
        assert_eq!(s.backend_state.as_deref(), Some("Running"));
        assert_eq!(s.tailnet_name.as_deref(), Some("desktop.tailnet.ts.net"));
        assert_eq!(s.ips, ["100.101.102.103", "fd7a:115c:a1e0::1"]);
        assert_eq!(s.auth_url, None);
    }

    #[test]
    fn parses_needs_login_and_rejects_non_json() {
        let s = parse_status(
            r#"{"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/abc","Self":null}"#,
        )
        .unwrap();
        assert_eq!(s.backend_state.as_deref(), Some("NeedsLogin"));
        assert_eq!(
            s.auth_url.as_deref(),
            Some("https://login.tailscale.com/a/abc")
        );
        assert!(s.ips.is_empty());
        assert!(parse_status("failed to connect to local Tailscale daemon").is_none());
        assert_eq!(
            parse_version("1.80.0\n  tailscale commit: x\n").as_deref(),
            Some("1.80.0")
        );
    }

    #[test]
    fn parses_serve_status_text_and_json() {
        let s = parse_serve_status(
            "https://my-pc.tailnet.ts.net (tailnet only)\n|-- / proxy http://127.0.0.1:4317\n",
        );
        assert_eq!(
            s,
            ServeStatus {
                url: Some("https://my-pc.tailnet.ts.net".into()),
                funnel: false,
                proxy: Some("http://127.0.0.1:4317".into()),
            }
        );
        assert!(parse_serve_status("https://my-pc.tailnet.ts.net (Funnel on)\n").funnel);
        let s = parse_serve_status(
            r#"{"Web":{"my-pc.tailnet.ts.net:8443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:4317"}}}},
                "AllowFunnel":{"my-pc.tailnet.ts.net:8443":true}}"#,
        );
        assert_eq!(
            s.url.as_deref(),
            Some("https://my-pc.tailnet.ts.net:8443")
        );
        assert_eq!(s.proxy.as_deref(), Some("http://127.0.0.1:4317"));
        assert!(s.funnel);
        assert_eq!(
            parse_serve_status("No serve config\n"),
            ServeStatus::default()
        );
    }

    /// Scripted runner: answers by matching the joined args.
    struct Fake {
        rules: Vec<(&'static str, Output)>,
        calls: Arc<Mutex<Vec<String>>>,
        queue: Mutex<VecDeque<()>>,
    }

    fn out(code: i32, stdout: &str, stderr: &str) -> Output {
        Output {
            code,
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    impl Runner for Fake {
        async fn run(&self, _program: &Path, args: &[String]) -> Result<Output, String> {
            let joined = args.join(" ");
            self.calls.lock().unwrap().push(joined.clone());
            let _ = &self.queue;
            self.rules
                .iter()
                .find(|(k, _)| joined == *k)
                .map(|(_, o)| o.clone())
                .ok_or_else(|| format!("unexpected call: {joined}"))
        }
    }

    fn fake(rules: Vec<(&'static str, Output)>) -> (Fake, Arc<Mutex<Vec<String>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (
            Fake {
                rules,
                calls: calls.clone(),
                queue: Mutex::new(VecDeque::new()),
            },
            calls,
        )
    }

    /// Point detection at a real file so `detect` finds a CLI without Tailscale installed.
    fn fake_bin() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tsmon-bin-{}", std::process::id()));
        touch(&dir, exe_name())
    }

    #[tokio::test]
    async fn status_reports_connected_node() {
        let (f, _) = fake(vec![
            ("version", out(0, "1.80.0\n", "")),
            ("status --json", out(0, RUNNING, "")),
        ]);
        let m = Monitor::new(f, Some(fake_bin()));
        let s = m.status().await;
        assert!(s.installed && s.connected);
        assert_eq!(s.version.as_deref(), Some("1.80.0"));
        assert_eq!(s.tailnet_name.as_deref(), Some("desktop.tailnet.ts.net"));
    }

    #[tokio::test]
    async fn status_reports_service_not_running() {
        let (f, _) = fake(vec![
            ("version", out(0, "1.80.0\n", "")),
            (
                "status --json",
                out(
                    1,
                    "",
                    "failed to connect to local Tailscale daemon; is tailscaled running?",
                ),
            ),
        ]);
        let s = Monitor::new(f, Some(fake_bin())).status().await;
        assert!(s.installed && !s.connected);
        assert_eq!(s.backend_state.as_deref(), Some("not running"));
    }

    #[tokio::test]
    async fn serve_publishes_and_off_removes_only_owned() {
        let (f, calls) = fake(vec![
            ("version", out(0, "1.80.0\n", "")),
            ("serve --bg --yes 4317", out(0, "", "")),
            ("serve --https=443 off", out(0, "", "")),
            (
                "serve status",
                out(
                    0,
                    "https://desktop.tailnet.ts.net (tailnet only)\n|-- / proxy http://127.0.0.1:4317\n",
                    "",
                ),
            ),
        ]);
        // `serve status` before and after both answer the published config here, so make the
        // first one "No serve config" through a stateful wrapper instead.
        let m = Monitor::new(
            Stateful {
                inner: f,
                before: Mutex::new(true),
            },
            Some(fake_bin()),
        );
        let r = m.serve(4317).await;
        assert!(r.ok, "{}", r.message);
        assert_eq!(r.url.as_deref(), Some("https://desktop.tailnet.ts.net"));
        assert!(
            calls
                .lock()
                .unwrap()
                .contains(&"serve --bg --yes 4317".to_string())
        );
        let off = m.serve_off(4317).await;
        assert!(off.ok);
        assert!(
            calls
                .lock()
                .unwrap()
                .contains(&"serve --https=443 off".to_string())
        );

        // Not owned any more: a second off leaves it alone.
        let n = calls.lock().unwrap().len();
        let off = m.serve_off(4317).await;
        assert!(off.message.contains("left in place"));
        assert_eq!(
            calls.lock().unwrap()[n..]
                .iter()
                .filter(|c| c.contains("off"))
                .count(),
            0
        );
    }

    struct Stateful {
        inner: Fake,
        before: Mutex<bool>,
    }

    impl Runner for Stateful {
        async fn run(&self, program: &Path, args: &[String]) -> Result<Output, String> {
            if args.join(" ") == "serve status" {
                let mut before = self.before.lock().unwrap();
                if *before {
                    *before = false;
                    self.inner.calls.lock().unwrap().push("serve status".into());
                    return Ok(out(0, "No serve config\n", ""));
                }
            }
            self.inner.run(program, args).await
        }
    }

    #[tokio::test]
    async fn serve_refuses_funnel() {
        let (f, calls) = fake(vec![
            ("version", out(0, "1.80.0\n", "")),
            (
                "serve status",
                out(0, "https://my-pc.tail.ts.net (Funnel on)\n", ""),
            ),
        ]);
        let r = Monitor::new(f, Some(fake_bin())).serve(4317).await;
        assert!(!r.ok);
        assert!(r.message.contains("Funnel"));
        assert!(!calls.lock().unwrap().iter().any(|c| c.contains("--bg")));
    }

    #[tokio::test]
    async fn serve_retries_without_yes_on_old_cli() {
        let (f, calls) = fake(vec![
            ("version", out(0, "1.40.0\n", "")),
            (
                "serve --bg --yes 4317",
                out(2, "", "flag provided but not defined: -yes"),
            ),
            ("serve --bg 4317", out(0, "", "")),
            (
                "serve status",
                out(
                    0,
                    "https://my-pc.tail.ts.net (tailnet only)\n|-- / proxy http://127.0.0.1:4317\n",
                    "",
                ),
            ),
        ]);
        let m = Monitor::new(
            Stateful {
                inner: f,
                before: Mutex::new(true),
            },
            Some(fake_bin()),
        );
        let r = m.serve(4317).await;
        assert!(r.ok, "{}", r.message);
        assert!(
            calls
                .lock()
                .unwrap()
                .contains(&"serve --bg 4317".to_string())
        );
    }

    #[tokio::test]
    async fn start_is_noop_when_connected_and_reports_login() {
        let (f, calls) = fake(vec![
            ("version", out(0, "1.80.0\n", "")),
            ("status --json", out(0, RUNNING, "")),
        ]);
        let r = Monitor::new(f, Some(fake_bin())).start().await;
        assert!(r.ok);
        assert!(!calls.lock().unwrap().iter().any(|c| c.starts_with("up")));

        let (f, _) = fake(vec![
            ("version", out(0, "1.80.0\n", "")),
            (
                "status --json",
                out(
                    0,
                    r#"{"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/xyz"}"#,
                    "",
                ),
            ),
            (
                "up --timeout=10s",
                out(
                    1,
                    "",
                    "To authenticate, visit:\n\nhttps://login.tailscale.com/a/xyz\n",
                ),
            ),
        ]);
        let r = Monitor::new(f, Some(fake_bin())).start().await;
        assert!(!r.ok && r.needs_user);
        assert_eq!(
            r.auth_url.as_deref(),
            Some("https://login.tailscale.com/a/xyz")
        );
        assert!(r.message.contains("log in"));
    }

    #[tokio::test]
    async fn start_reports_up_output_backend_state_and_hint() {
        let stopped = r#"{"BackendState":"NoState"}"#;
        let (f, _) = fake(vec![
            ("version", out(0, "1.80.0\n", "")),
            ("status --json", out(0, stopped, "")),
            ("up --timeout=20s", out(1, "", "")),
        ]);
        let r = Monitor::new(f, Some(fake_bin())).start().await;
        assert!(!r.ok);
        assert!(
            r.message
                .starts_with("`tailscale up` did not connect (backend state: NoState).")
        );
        if cfg!(windows) {
            assert!(r.message.contains("Hint: start the Tailscale tray app"));
        }

        let (f, _) = fake(vec![
            ("version", out(0, "1.80.0\n", "")),
            ("status --json", out(0, stopped, "")),
            ("up --timeout=20s", out(1, "", "some tailscale error\n")),
        ]);
        let r = Monitor::new(f, Some(fake_bin())).start().await;
        assert!(r.message.contains("Output: some tailscale error"));
        assert!(r.steps.iter().any(|s| s.contains("some tailscale error")));
    }
}

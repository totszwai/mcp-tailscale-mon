//! Settings: env vars win over `config.toml` (current directory, then next to the exe).

use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Config {
    /// Explicit path to the tailscale CLI (or its folder).
    pub path: Option<PathBuf>,
    /// Start Tailscale when this server starts.
    pub autostart: bool,
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    path: Option<String>,
    autostart: Option<bool>,
}

/// `1`, `true`, `yes`, `on` (any case) are true; anything else is false.
pub fn parse_bool(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn config_file() -> Option<PathBuf> {
    let cwd = PathBuf::from("config.toml");
    if cwd.is_file() {
        return Some(cwd);
    }
    let exe_dir = std::env::current_exe().ok()?.parent()?.join("config.toml");
    exe_dir.is_file().then_some(exe_dir)
}

pub fn load() -> Config {
    let file = config_file()
        .and_then(|p| match std::fs::read_to_string(&p) {
            Ok(text) => Some((p, text)),
            Err(err) => {
                eprintln!("mcp-tailscale-mon: cannot read config.toml: {err}");
                None
            }
        })
        .map(|(p, text)| parse_file(&p, &text))
        .unwrap_or_default();
    merge(
        file,
        std::env::var("TAILSCALE_PATH").ok(),
        std::env::var("TAILSCALE_AUTOSTART").ok(),
    )
}

fn parse_file(path: &Path, text: &str) -> FileConfig {
    toml::from_str(text).unwrap_or_else(|err| {
        eprintln!(
            "mcp-tailscale-mon: ignoring invalid {}: {err}",
            path.display()
        );
        FileConfig::default()
    })
}

fn merge(file: FileConfig, env_path: Option<String>, env_autostart: Option<String>) -> Config {
    let path = env_path
        .filter(|p| !p.trim().is_empty())
        .or(file.path.filter(|p| !p.trim().is_empty()))
        .map(PathBuf::from);
    let autostart = match env_autostart {
        Some(v) => parse_bool(&v),
        None => file.autostart.unwrap_or(false),
    };
    Config { path, autostart }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_overrides_file() {
        let file: FileConfig = toml::from_str("path = \"/opt/ts\"\nautostart = true\n").unwrap();
        let c = merge(file, Some("/env/ts".into()), Some("0".into()));
        assert_eq!(
            c,
            Config {
                path: Some("/env/ts".into()),
                autostart: false
            }
        );
    }

    #[test]
    fn file_used_when_env_missing() {
        let file: FileConfig =
            toml::from_str("path = 'C:/Program Files/Tailscale'\nautostart = true").unwrap();
        let c = merge(file, None, None);
        assert_eq!(
            c,
            Config {
                path: Some("C:/Program Files/Tailscale".into()),
                autostart: true
            }
        );
        assert_eq!(merge(FileConfig::default(), None, None), Config::default());
    }
}

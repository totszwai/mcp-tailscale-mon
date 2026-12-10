# mcp-tailscale-mon

A small [MCP](https://modelcontextprotocol.io) server (stdio) that checks, starts and publishes through [Tailscale](https://tailscale.com). It can run on its own or as a child of [mcpserve](https://github.com/totszwai/mcpserve).

Written in Rust with the official [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk) SDK.

## Tools

| Tool | What it does |
|---|---|
| `tailscale_status` | Whether Tailscale is installed, the CLI path and where it was found, version, backend state (`Running`, `Stopped`, `NeedsLogin`, `NeedsMachineAuth`, `not running`), this device's tailnet name and IPs. |
| `tailscale_start` | If Tailscale is installed but not running or not connected: starts the service (Windows `sc start Tailscale`, Linux `systemctl start tailscaled`) or the app (Windows tray app `tailscale-ipn.exe` if the service did not start, macOS `open -a Tailscale`), then runs `tailscale up`. If a login or administrator rights are needed, it returns `needs_user: true` and the login URL instead of waiting. |
| `tailscale_serve` | `port`: publish `http://127.0.0.1:<port>` on the tailnet with `tailscale serve --bg` (tailnet only, never Funnel) and return the tailnet HTTPS URL. `off: true`: turn that listener off again, only if this server created it. Refuses when Funnel is on, retries without `--yes` on older CLIs, leaves a serve config that already proxies the port alone. |
| `tailscale_serve_status` | The current `tailscale serve` config: tailnet URL, local proxy target, whether Funnel is on. |

Every `tailscale` command has a timeout, and on Windows launched commands do not open a console window.

## Settings

| Setting | Env var | `config.toml` | Default |
|---|---|---|---|
| Tailscale CLI path (file or folder) | `TAILSCALE_PATH` | `path` | search PATH, then OS defaults |
| Start Tailscale when this server starts | `TAILSCALE_AUTOSTART` | `autostart` | `false` |

Env vars win over `config.toml`. The file is read from the working directory, then from the folder of the exe. See [config.example.toml](config.example.toml).

Detection order: configured path, then `PATH`, then the OS defaults (Windows `C:\Program Files\Tailscale\tailscale.exe` and `C:\Program Files (x86)\Tailscale\tailscale.exe`, macOS `/Applications/Tailscale.app/Contents/MacOS/Tailscale`, Linux `/usr/bin/tailscale` and `/usr/local/bin/tailscale`).

## Build

```sh
cargo build --release   # target/release/mcp-tailscale-mon(.exe)
cargo test
cargo clippy
```

## Use with mcpserve

In mcpserve's `config.toml`:

```toml
[[mcp]]
name = "tailscale"
command = "C:/tools/mcp-tailscale-mon/mcp-tailscale-mon.exe"
args = []
env = { TAILSCALE_AUTOSTART = "true" }
# env = { TAILSCALE_PATH = "C:/Program Files/Tailscale/tailscale.exe", TAILSCALE_AUTOSTART = "true" }
```

## Use with any MCP client

Claude Desktop (`claude_desktop_config.json`) or Cursor (`mcp.json`):

```json
{
  "mcpServers": {
    "tailscale": {
      "command": "C:/tools/mcp-tailscale-mon/mcp-tailscale-mon.exe",
      "env": { "TAILSCALE_AUTOSTART": "false" }
    }
  }
}
```

## Limits

- Starting the Tailscale service can need administrator rights. The server reports that; it does not ask for elevation.
- `tailscale serve` ownership is remembered only while this server runs. After a restart, `off` leaves the serve config in place.
- Serve is tailnet-only. It never calls `tailscale funnel`.

## License

MIT

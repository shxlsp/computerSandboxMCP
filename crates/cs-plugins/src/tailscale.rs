use crate::traits::{DiagnosticStep, NetworkTransportPlugin, PeerContext, PluginHealth, PluginManifest};
use async_trait::async_trait;
use cs_core::{CsError, CsResult};
use serde_json::{json, Value};
use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// First-party Tailscale Serve plugin (macOS + Windows).
/// Uses lowercase symlink on macOS when invoking the app-bundle CLI binary so argv[0]
/// never accidentally opens the GUI app, and drains pipes concurrently to prevent 64KB deadlocks.
pub struct TailscalePlugin;

impl TailscalePlugin {
    pub fn new() -> Self {
        Self
    }

    pub fn find_cli() -> Option<PathBuf> {
        #[cfg(target_os = "macos")]
        {
            for cand in ["/usr/local/bin/tailscale", "/opt/homebrew/bin/tailscale"] {
                let p = PathBuf::from(cand);
                if p.exists() {
                    return Some(p);
                }
            }
            let bundle = PathBuf::from("/Applications/Tailscale.app/Contents/MacOS/Tailscale");
            if bundle.exists() {
                if let Some(cache) = dirs::cache_dir() {
                    let bin_dir = cache.join("computer-sandbox-mcp").join("bin");
                    let _ = std::fs::create_dir_all(&bin_dir);
                    let link = bin_dir.join("tailscale");
                    let _ = std::fs::remove_file(&link);
                    if std::os::unix::fs::symlink(&bundle, &link).is_ok() {
                        return Some(link);
                    }
                }
            }
            None
        }
        #[cfg(target_os = "windows")]
        {
            let p = PathBuf::from(r"C:\Program Files\Tailscale\tailscale.exe");
            p.exists().then_some(p)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let p = PathBuf::from("/usr/bin/tailscale");
            p.exists().then_some(p)
        }
    }

    fn run_cli(cli: &PathBuf, args: &[&str], timeout_secs: u64) -> CsResult<(i32, String)> {
        let mut child = Command::new(cli)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| CsError::new(cs_core::ErrorCode::PluginError, format!("spawn tailscale failed: {e}")))?;

        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let out_t = std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(ref mut r) = stdout {
                let _ = r.read_to_end(&mut b);
            }
            b
        });
        let err_t = std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(ref mut r) = stderr {
                let _ = r.read_to_end(&mut b);
            }
            b
        });

        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let code = loop {
            if let Ok(Some(st)) = child.try_wait() {
                break st.code().unwrap_or(-1);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CsError::new(
                    cs_core::ErrorCode::PluginError,
                    format!("tailscale {:?} timed out after {timeout_secs}s", args),
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut combined = String::from_utf8_lossy(&out_t.join().unwrap_or_default()).into_owned();
        let err_s = String::from_utf8_lossy(&err_t.join().unwrap_or_default()).into_owned();
        if !err_s.trim().is_empty() {
            combined.push('\n');
            combined.push_str(&err_s);
        }
        Ok((code, combined))
    }

    fn parse_status_json(raw: &str) -> Option<Value> {
        let lo = raw.find('{')?;
        let hi = raw.rfind('}')?;
        if hi < lo {
            return None;
        }
        serde_json::from_str(&raw[lo..=hi]).ok()
    }

    fn parse_serve_url(out: &str, local_port: u16) -> Option<String> {
        let target = format!("127.0.0.1:{local_port}");
        if !out.contains(&target) {
            return None;
        }
        out.lines()
            .find(|l| l.contains("https://"))
            .and_then(|l| {
                l.split_whitespace()
                    .find(|tok| tok.starts_with("https://"))
                    .map(|u| u.trim_end_matches('/').to_string())
            })
    }

    fn check_serve_for_port(cli: &PathBuf, local_port: u16) -> Option<String> {
        let (code, out) = Self::run_cli(cli, &["serve", "status"], 10).ok()?;
        if code == 0 {
            Self::parse_serve_url(&out, local_port)
        } else {
            None
        }
    }
}

impl Default for TailscalePlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl NetworkTransportPlugin for TailscalePlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "tailscale".to_string(),
            name: "Tailscale Serve".to_string(),
            version: "1.0.0".to_string(),
            description: "Expose the local MCP gateway safely over your private Tailnet via HTTPS Serve.".to_string(),
            config_schema: json!({
                "type": "object",
                "properties": {
                    "https_port": { "type": "integer", "default": 443, "description": "Tailscale HTTPS serve port" }
                }
            }),
        }
    }

    async fn probe(&self) -> PluginHealth {
        let Some(cli) = Self::find_cli() else {
            return PluginHealth::NotInstalled {
                install_url: "https://tailscale.com/download".to_string(),
            };
        };
        let status = tokio::task::spawn_blocking(move || Self::run_cli(&cli, &["status", "--json"], 10))
            .await
            .ok()
            .and_then(Result::ok);
        let Some((code, out)) = status else {
            return PluginHealth::Error {
                code: "PROBE_FAILED".into(),
                message: "failed to query tailscale status".into(),
            };
        };
        if code != 0 {
            return PluginHealth::Stopped;
        }
        let Some(val) = Self::parse_status_json(&out) else {
            return PluginHealth::Error {
                code: "PARSE_ERROR".into(),
                message: "invalid JSON from tailscale status".into(),
            };
        };
        let state = val
            .get("BackendState")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown");
        match state {
            "Running" => {
                let ip = val
                    .pointer("/Self/TailscaleIPs/0")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string);
                let dns = val
                    .pointer("/Self/DNSName")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim_end_matches('.').to_string());
                PluginHealth::Ready {
                    endpoint_url: dns
                        .as_ref()
                        .map(|d| format!("https://{d}/mcp"))
                        .unwrap_or_default(),
                    bind_ip: ip,
                    node_name: dns,
                }
            }
            "NeedsLogin" => PluginHealth::NeedsAuth {
                hint: "Please sign in inside the Tailscale app".into(),
            },
            "Stopped" => PluginHealth::Stopped,
            other => PluginHealth::Error {
                code: other.to_string(),
                message: format!("Tailscale backend state: {other}"),
            },
        }
    }

    async fn start(&self, local_port: u16, cfg: Value) -> CsResult<PluginHealth> {
        let health = self.probe().await;
        let PluginHealth::Ready {
            bind_ip,
            node_name,
            endpoint_url: _,
        } = health
        else {
            return Ok(health);
        };
        let cli = Self::find_cli().ok_or_else(|| {
            CsError::new(cs_core::ErrorCode::PluginError, "tailscale CLI not found")
        })?;
        let https_port = cfg
            .get("https_port")
            .and_then(|v| v.as_u64())
            .unwrap_or(443);

        let cli_c = cli.clone();
        let existing = tokio::task::spawn_blocking(move || Self::check_serve_for_port(&cli_c, local_port))
            .await
            .ok()
            .flatten();

        let serve_base = if let Some(url) = existing {
            url
        } else {
            let cli_s = cli.clone();
            let https_arg = format!("--https={https_port}");
            let target_arg = format!("http://127.0.0.1:{local_port}");
            let (code, out) = tokio::task::spawn_blocking(move || {
                Self::run_cli(&cli_s, &["serve", "--bg", &https_arg, &target_arg], 20)
            })
            .await
            .map_err(|e| CsError::internal(e.to_string()))??;
            if code != 0 {
                return Ok(PluginHealth::Error {
                    code: format!("SERVE_EXIT_{code}"),
                    message: out.trim().to_string(),
                });
            }
            node_name
                .as_ref()
                .map(|d| format!("https://{d}"))
                .unwrap_or_default()
        };

        let endpoint_url = if serve_base.is_empty() {
            format!("http://127.0.0.1:{local_port}/mcp")
        } else if serve_base.ends_with("/mcp") {
            serve_base
        } else {
            format!("{}/mcp", serve_base.trim_end_matches('/'))
        };

        Ok(PluginHealth::Ready {
            endpoint_url,
            bind_ip,
            node_name,
        })
    }

    async fn stop(&self) -> CsResult<()> {
        // Only disable the HTTPS serve handler rather than running `serve reset`,
        // so unrelated user Tailscale Serve mappings remain untouched.
        if let Some(cli) = Self::find_cli() {
            let _ = tokio::task::spawn_blocking(move || {
                Self::run_cli(&cli, &["serve", "--https=443", "off"], 10)
            })
            .await;
        }
        Ok(())
    }

    async fn validate_peer(&self, peer_ip: IpAddr, _headers: &http::HeaderMap) -> Result<PeerContext, String> {
        let is_loopback = peer_ip.is_loopback();
        let is_tailnet = match peer_ip {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                oct[0] == 100 && (64..=127).contains(&oct[1])
            }
            IpAddr::V6(_) => false,
        };
        if !is_loopback && !is_tailnet {
            return Err(format!("peer IP {peer_ip} is neither loopback nor Tailnet"));
        }
        Ok(PeerContext {
            peer_label: if is_tailnet {
                format!("tailscale:{peer_ip}")
            } else {
                format!("local:{peer_ip}")
            },
            verified: true,
        })
    }

    async fn diagnose(&self, local_port: u16) -> Vec<DiagnosticStep> {
        let mut steps = Vec::new();
        let cli_opt = Self::find_cli();
        steps.push(DiagnosticStep {
            name: "Tailscale CLI".into(),
            ok: cli_opt.is_some(),
            detail: cli_opt
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "Not installed".into()),
        });
        let health = self.probe().await;
        let connected = matches!(health, PluginHealth::Ready { .. });
        steps.push(DiagnosticStep {
            name: "Tailnet Connection".into(),
            ok: connected,
            detail: format!("{health:?}"),
        });
        let serve_url = if let Some(cli) = cli_opt {
            tokio::task::spawn_blocking(move || Self::check_serve_for_port(&cli, local_port))
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        steps.push(DiagnosticStep {
            name: "HTTPS Serve Forwarding".into(),
            ok: serve_url.is_some(),
            detail: serve_url
                .unwrap_or_else(|| format!("Not forwarding to 127.0.0.1:{local_port}")),
        });
        steps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_serve_url_strips_tailnet_only_suffix() {
        let sample = "https://zbmac-jkdcfqd6c4.tail395294.ts.net (tailnet only)\n|-- / proxy http://127.0.0.1:8931\n";
        assert_eq!(
            TailscalePlugin::parse_serve_url(sample, 8931).as_deref(),
            Some("https://zbmac-jkdcfqd6c4.tail395294.ts.net")
        );
        assert_eq!(TailscalePlugin::parse_serve_url(sample, 9999), None);
    }
}

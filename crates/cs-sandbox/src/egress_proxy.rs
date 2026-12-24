use cs_core::{CsError, CsResult};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// Returns true if the IP is loopback, private, link-local, or Tailscale CGNAT (`100.64.0.0/10`).
pub fn is_blocked_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_internal_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
        }
    }
}

pub fn is_domain_allowed(host: &str, allowed_domains: &[String]) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h == "localhost" || h.ends_with(".local") || h.ends_with(".internal") {
        return false;
    }
    allowed_domains.iter().any(|pattern| {
        let p = pattern.trim().to_ascii_lowercase();
        if let Some(suffix) = p.strip_prefix("*.") {
            h == suffix || h.ends_with(&format!(".{suffix}"))
        } else {
            h == p || h.ends_with(&format!(".{p}"))
        }
    })
}

/// Ephemeral localhost HTTP CONNECT proxy enforcing a strict domain allowlist
/// and blocking loopback/private/Tailnet IPs (solves Seatbelt's coarse network rules).
pub struct EgressProxy {
    pub port: u16,
    cancel: CancellationToken,
}

impl EgressProxy {
    pub async fn start(allowed_domains: Vec<String>) -> CsResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let allow = Arc::new(allowed_domains);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((client, _)) = res else { break };
                        let allow_c = allow.clone();
                        tokio::spawn(async move {
                            let _ = handle_connect(client, &allow_c).await;
                        });
                    }
                }
            }
        });

        Ok(Self { port, cancel })
    }

    pub fn proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn stop(&self) {
        self.cancel.cancel();
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn handle_connect(mut client: TcpStream, allowed: &[String]) -> CsResult<()> {
    let mut reader = BufReader::new(&mut client);
    let mut first_line = String::new();
    let n = reader.read_line(&mut first_line).await?;
    if n == 0 {
        return Ok(());
    }
    // Drain remaining request headers.
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).await? == 0 || h == "\r\n" || h == "\n" {
            break;
        }
    }
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 || !parts[0].eq_ignore_ascii_case("CONNECT") {
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }
    let target = parts[1];
    let Some((host, port_s)) = target.rsplit_once(':') else {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    };
    let clean_host = host.trim_matches(['[', ']']);
    let port: u16 = port_s.parse().unwrap_or(443);

    if !is_domain_allowed(clean_host, allowed) {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(CsError::hard_deny(format!(
            "egress domain not allowed: {clean_host}"
        )));
    }

    let addrs = tokio::net::lookup_host((clean_host, port)).await?;
    let mut chosen = None;
    for addr in addrs {
        if is_blocked_internal_ip(addr.ip()) {
            let _ = client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Err(CsError::hard_deny(format!(
                "egress target resolved to blocked internal/tailnet IP: {}",
                addr.ip()
            )));
        }
        if chosen.is_none() {
            chosen = Some(addr);
        }
    }
    let Some(remote_addr) = chosen else {
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    };

    let mut upstream = TcpStream::connect(remote_addr).await?;
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_loopback_private_and_tailnet_ips() {
        assert!(is_blocked_internal_ip("127.0.0.1".parse().unwrap()));
        assert!(is_blocked_internal_ip("10.0.0.5".parse().unwrap()));
        assert!(is_blocked_internal_ip("192.168.1.1".parse().unwrap()));
        assert!(is_blocked_internal_ip("100.64.0.1".parse().unwrap()));
        assert!(is_blocked_internal_ip("100.127.255.254".parse().unwrap()));
        assert!(!is_blocked_internal_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_blocked_internal_ip("100.63.255.1".parse().unwrap()));
    }

    #[test]
    fn domain_allowlist_checks_exact_and_subdomains() {
        let allow = vec!["github.com".into(), "registry.npmjs.org".into()];
        assert!(is_domain_allowed("github.com", &allow));
        assert!(is_domain_allowed("api.github.com", &allow));
        assert!(!is_domain_allowed("evilgithub.com", &allow));
        assert!(!is_domain_allowed("localhost", &allow));
    }
}

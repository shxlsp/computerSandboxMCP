use cs_core::{CsError, CsResult};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// Returns true if the IP is loopback, private, link-local, or Tailscale CGNAT (`100.64.0.0/10`).
pub fn is_blocked_internal_ip(ip: IpAddr) -> bool {
    is_blocked_ip_with_options(ip, false)
}

/// Same as `is_blocked_internal_ip`, optionally allowing RFC1918 (`10.0.0.0/8`,
/// `172.16.0.0/12`, `192.168.0.0/16`). Loopback, link-local, and Tailnet (`100.64.0.0/10`)
/// remain ALWAYS blocked.
pub fn is_blocked_ip_with_options(ip: IpAddr, allow_rfc1918: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
            let block_private = !allow_rfc1918 && v4.is_private();
            v4.is_loopback()
                || block_private
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ip_with_options(IpAddr::V4(v4), allow_rfc1918);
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
    is_domain_allowed_with_options(host, allowed_domains, false)
}

pub fn is_domain_allowed_with_options(
    host: &str,
    allowed_domains: &[String],
    allow_rfc1918: bool,
) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h == "localhost" || h.ends_with(".local") {
        return false;
    }
    if !allow_rfc1918 && h.ends_with(".internal") {
        return false;
    }
    if allow_rfc1918 {
        if let Ok(ip) = h.parse::<IpAddr>() {
            if let IpAddr::V4(v4) = ip {
                if v4.is_private() && !is_blocked_ip_with_options(ip, true) {
                    if allowed_domains.is_empty() {
                        return true;
                    }
                    return allowed_domains.iter().any(|p| p.trim().eq_ignore_ascii_case(&h));
                }
            }
        }
    }
    allowed_domains.iter().any(|pattern| {
        let p = pattern.trim().to_ascii_lowercase();
        if p.is_empty() {
            return false;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            h == suffix || h.ends_with(&format!(".{suffix}"))
        } else {
            h == p || h.ends_with(&format!(".{p}"))
        }
    })
}

/// Ephemeral localhost HTTP CONNECT proxy enforcing a strict domain allowlist
/// and blocking loopback/link-local/Tailnet (and optionally RFC1918) IPs.
pub struct EgressProxy {
    pub port: u16,
    cancel: CancellationToken,
}

impl EgressProxy {
    pub async fn start(allowed_domains: Vec<String>) -> CsResult<Self> {
        Self::start_with_options(allowed_domains, false).await
    }

    pub async fn start_with_options(
        allowed_domains: Vec<String>,
        allow_rfc1918: bool,
    ) -> CsResult<Self> {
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
                            let _ = handle_connect(client, &allow_c, allow_rfc1918).await;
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

async fn handle_connect(
    mut client: TcpStream,
    allowed: &[String],
    allow_rfc1918: bool,
) -> CsResult<()> {
    let mut reader = BufReader::new(&mut client);
    let mut first_line = String::new();
    let n = reader.read_line(&mut first_line).await?;
    if n == 0 {
        return Ok(());
    }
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

    if !is_domain_allowed_with_options(clean_host, allowed, allow_rfc1918) {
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
        if is_blocked_ip_with_options(addr.ip(), allow_rfc1918) {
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
        assert!(is_blocked_internal_ip("172.16.5.4".parse().unwrap()));
        assert!(is_blocked_internal_ip("192.168.1.1".parse().unwrap()));
        assert!(is_blocked_internal_ip("169.254.1.1".parse().unwrap()));
        assert!(is_blocked_internal_ip("100.64.0.1".parse().unwrap()));
        assert!(is_blocked_internal_ip("100.127.255.254".parse().unwrap()));
        assert!(!is_blocked_internal_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_blocked_internal_ip("100.63.255.1".parse().unwrap()));
    }

    #[test]
    fn allow_rfc1918_keeps_loopback_linklocal_and_tailnet_blocked() {
        assert!(!is_blocked_ip_with_options("10.0.0.5".parse().unwrap(), true));
        assert!(!is_blocked_ip_with_options("172.16.5.4".parse().unwrap(), true));
        assert!(!is_blocked_ip_with_options("192.168.1.1".parse().unwrap(), true));
        assert!(is_blocked_ip_with_options("127.0.0.1".parse().unwrap(), true));
        assert!(is_blocked_ip_with_options("::1".parse().unwrap(), true));
        assert!(is_blocked_ip_with_options("169.254.169.254".parse().unwrap(), true));
        assert!(is_blocked_ip_with_options("100.64.0.1".parse().unwrap(), true));
        assert!(is_blocked_ip_with_options("100.127.255.254".parse().unwrap(), true));
        assert!(is_domain_allowed_with_options("10.0.0.5", &[], true));
        assert!(!is_domain_allowed_with_options("127.0.0.1", &[], true));
        assert!(!is_domain_allowed_with_options("example.com", &[], true));
        assert!(is_domain_allowed_with_options("api.corp.internal", &["*.corp.internal".into()], true));
        assert!(!is_domain_allowed_with_options("api.corp.internal", &["*.corp.internal".into()], false));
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

use cs_core::{CsError, CsResult};
use cs_sandbox::is_blocked_internal_ip;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::time::Duration;
use url::Url;

/// Validate URL scheme, hostname, and ensure it is not targeting loopback/internal/Tailnet.
pub fn validate_public_http_url(raw: &str) -> CsResult<Url> {
    let parsed = Url::parse(raw.trim())
        .map_err(|e| CsError::invalid_args(format!("invalid url: {e}")))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(CsError::hard_deny(format!(
                "only http/https URLs allowed (got {other})"
            )))
        }
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| CsError::invalid_args("url missing host"))?
        .to_ascii_lowercase();
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err(CsError::hard_deny(
            "SSRF guard blocked localhost/internal domain",
        ));
    }
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_blocked_internal_ip(ip) {
            return Err(CsError::hard_deny(format!(
                "SSRF guard blocked internal/tailnet IP: {ip}"
            )));
        }
    }
    Ok(parsed)
}

async fn resolve_and_check_public(url: &Url) -> CsResult<Vec<std::net::SocketAddr>> {
    let host = url
        .host_str()
        .ok_or_else(|| CsError::invalid_args("url missing host"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_internal_ip(ip) {
            return Err(CsError::hard_deny(format!(
                "SSRF guard blocked internal/tailnet IP: {ip}"
            )));
        }
        return Ok(vec![std::net::SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| CsError::internal(format!("DNS lookup failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(CsError::internal("DNS returned no addresses"));
    }
    for addr in &addrs {
        if is_blocked_internal_ip(addr.ip()) {
            return Err(CsError::hard_deny(format!(
                "SSRF guard blocked domain resolving to internal/tailnet IP: {}",
                addr.ip()
            )));
        }
    }
    Ok(addrs)
}

fn strip_tag_block(html: &str, tag: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = String::with_capacity(html.len());
    let mut cursor = 0usize;
    while cursor < html.len() {
        if let Some(rel_s) = lower[cursor..].find(&open) {
            let abs_s = cursor + rel_s;
            out.push_str(&html[cursor..abs_s]);
            if let Some(rel_e) = lower[abs_s..].find(&close) {
                cursor = abs_s + rel_e + close.len();
            } else {
                break;
            }
        } else {
            out.push_str(&html[cursor..]);
            break;
        }
    }
    out
}

fn extract_readable(html: &str, final_url: &str) -> Value {
    let lower = html.to_ascii_lowercase();
    let title = if let (Some(s), Some(e)) = (lower.find("<title"), lower.find("</title>")) {
        lower[s..]
            .find('>')
            .and_then(|gt| {
                let start = s + gt + 1;
                (start <= e).then(|| html[start..e].trim().to_string())
            })
            .unwrap_or_default()
    } else {
        String::new()
    };

    let cleaned = strip_tag_block(&strip_tag_block(&strip_tag_block(html, "script"), "style"), "svg");
    let mut plain = String::with_capacity(cleaned.len().min(16_384));
    let mut in_tag = false;
    let mut last_ws = true;
    for ch in cleaned.chars() {
        if ch == '<' {
            in_tag = true;
            if !last_ws {
                plain.push('\n');
                last_ws = true;
            }
            continue;
        }
        if ch == '>' {
            in_tag = false;
            continue;
        }
        if in_tag {
            continue;
        }
        if ch.is_whitespace() {
            if !last_ws {
                plain.push(if ch == '\n' { '\n' } else { ' ' });
                last_ws = true;
            }
        } else {
            plain.push(ch);
            last_ws = false;
            if plain.chars().count() >= 12_000 {
                break;
            }
        }
    }

    let mut links = Vec::new();
    let mut scan = 0usize;
    while links.len() < 15 {
        let Some(pos) = lower[scan..].find("href=\"") else {
            break;
        };
        let start = scan + pos + 6;
        let Some(end) = html[start..].find('"') else {
            break;
        };
        let href = html[start..start + end].trim();
        scan = start + end + 1;
        if href.starts_with("http://") || href.starts_with("https://") {
            links.push(json!(href));
        }
    }

    json!({
        "url": final_url,
        "title": title,
        "text": plain.trim(),
        "links": links,
    })
}

/// Safely fetch a public HTTP/HTTPS page with per-hop SSRF + Tailnet (`100.64.0.0/10`) checks.
pub async fn web_fetch(raw_url: &str) -> CsResult<Value> {
    web_fetch_inner(raw_url, |url| async move { resolve_and_check_public(&url).await }).await
}

/// Test-only entry point allowing deterministic offline 302 redirect tests while still running
/// `validate_public_http_url` on every single hop. Never compiled unless `test-seam` is enabled.
#[cfg(feature = "test-seam")]
pub async fn web_fetch_with_test_resolver<F, Fut>(raw_url: &str, resolve: F) -> CsResult<Value>
where
    F: Fn(Url) -> Fut,
    Fut: std::future::Future<Output = CsResult<Vec<std::net::SocketAddr>>>,
{
    web_fetch_inner(raw_url, resolve).await
}

async fn web_fetch_inner<F, Fut>(raw_url: &str, resolve: F) -> CsResult<Value>
where
    F: Fn(Url) -> Fut,
    Fut: std::future::Future<Output = CsResult<Vec<std::net::SocketAddr>>>,
{
    let mut current = validate_public_http_url(raw_url)?;
    let mut resp_opt = None;
    for _ in 0..5 {
        let addrs = resolve(current.clone()).await?;
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(18))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(host) = current.host_str() {
            let clean = host.trim_matches(['[', ']']);
            if clean.parse::<IpAddr>().is_err() {
                builder = builder.resolve_to_addrs(clean, &addrs);
            }
        }
        let client = builder
            .build()
            .map_err(|e| CsError::internal(format!("http client init failed: {e}")))?;
        let resp = client
            .get(current.clone())
            .header(reqwest::header::USER_AGENT, "ComputerSandboxMCP/0.1")
            .send()
            .await
            .map_err(|e| CsError::internal(format!("fetch failed: {e}")))?;
        if resp.status().is_redirection() {
            let Some(loc) = resp.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()) else {
                resp_opt = Some(resp);
                break;
            };
            let next = current
                .join(loc)
                .map_err(|e| CsError::invalid_args(format!("invalid redirect: {e}")))?;
            current = validate_public_http_url(next.as_str())?;
            continue;
        }
        resp_opt = Some(resp);
        break;
    }

    let resp = resp_opt.ok_or_else(|| CsError::internal("too many redirects"))?;
    let final_url = resp.url().to_string();
    let status = resp.status();
    let ctype = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let body = resp
        .text()
        .await
        .map_err(|e| CsError::internal(format!("read body failed: {e}")))?;
    if !status.is_success() {
        return Err(CsError::internal(format!("remote returned HTTP {status}")));
    }
    if ctype.contains("json") || ctype.starts_with("text/plain") {
        let clipped: String = body.chars().take(12_000).collect();
        Ok(json!({ "url": final_url, "text": clipped }))
    } else {
        Ok(extract_readable(&body, &final_url))
    }
}

/// DuckDuckGo HTML search without stealing user browser focus.
pub async fn web_search(query: &str, limit: usize) -> CsResult<Value> {
    let q = query.trim();
    if q.is_empty() {
        return Err(CsError::invalid_args("search query cannot be empty"));
    }
    let mut url = Url::parse("https://html.duckduckgo.com/html/").unwrap();
    url.query_pairs_mut().append_pair("q", q);
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(18))
        .build()
        .map_err(|e| CsError::internal(e.to_string()))?;
    let body = client
        .get(url)
        .header(reqwest::header::USER_AGENT, "Mozilla/5.0 ComputerSandboxMCP/0.1")
        .send()
        .await
        .map_err(|e| CsError::internal(format!("search failed: {e}")))?
        .text()
        .await
        .map_err(|e| CsError::internal(e.to_string()))?;

    let cap = limit.clamp(1, 20);
    let mut results = Vec::new();
    let mut scan = 0usize;
    while results.len() < cap {
        let Some(rel) = body[scan..].find("result__a") else {
            break;
        };
        let pos = scan + rel;
        let mut end = (pos + 1200).min(body.len());
        while end > pos && !body.is_char_boundary(end) {
            end -= 1;
        }
        let seg = &body[pos..end];
        let href = seg
            .find("href=\"")
            .and_then(|hs| {
                let s = &seg[hs + 6..];
                s.find('"').map(|he| s[..he].to_string())
            })
            .unwrap_or_default();
        let clean_href = if let Some(u_pos) = href.find("uddg=") {
            let enc = href[u_pos + 5..].split('&').next().unwrap_or("");
            url::form_urlencoded::parse(enc.as_bytes())
                .next()
                .map(|(k, _)| k.into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or(href)
        } else {
            href
        };
        let title = seg
            .find('>')
            .and_then(|gt| {
                let after = &seg[gt + 1..];
                after.find("</a>").map(|e| after[..e].trim().to_string())
            })
            .unwrap_or_default();
        if !title.is_empty() && !clean_href.is_empty() {
            results.push(json!({ "title": title, "url": clean_href }));
        }
        scan = pos + 16;
    }
    Ok(json!({ "query": q, "results": results }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_tailnet_and_localhost_urls() {
        assert!(validate_public_http_url("http://127.0.0.1:8931/mcp").is_err());
        assert!(validate_public_http_url("http://100.64.0.12:8080/admin").is_err());
        assert!(validate_public_http_url("http://localhost:3000").is_err());
        assert!(validate_public_http_url("file:///etc/passwd").is_err());
        assert!(validate_public_http_url("https://example.com/docs").is_ok());
    }
}

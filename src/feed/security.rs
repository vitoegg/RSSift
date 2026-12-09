use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use url::Url;

use super::FetchError;

pub(super) struct SafeDnsResolver {
    pub(super) allow_private: bool,
    pub(super) proxy_hosts: Arc<HashSet<String>>,
}

impl reqwest::dns::Resolve for SafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allow_private = self.allow_private;
        let proxy_hosts = Arc::clone(&self.proxy_hosts);
        Box::pin(async move {
            let lower = host.trim_end_matches('.').to_ascii_lowercase();
            if is_blocked_metadata_host(&lower) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "blocked metadata host").into());
            }
            let can_private = allow_private || proxy_hosts.contains(&lower);
            if !can_private && is_localhost_name(&lower) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "blocked loopback host").into());
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|sa| !is_globally_blocked_ip(sa.ip()) && (can_private || !is_non_public_ip(sa.ip())))
                .collect();
            if addrs.is_empty() {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SSRF policy blocked address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

pub(super) fn collect_proxy_hosts() -> HashSet<String> {
    ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        .into_iter()
        .filter_map(|k| std::env::var(k).ok())
        .filter_map(|raw| Url::parse(raw.trim()).ok())
        .filter_map(|u| {
            u.host_str().map(|h| {
                h.trim_matches(|c| c == '[' || c == ']')
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
        })
        .collect()
}

pub fn validate_http_url(raw: &str) -> Result<String, String> {
    parse_and_validate_url(raw, true)
        .map(String::from)
        .map_err(|e| e.to_string())
}

pub(super) fn parse_and_validate_url(raw: &str, allow_private: bool) -> Result<Url, FetchError> {
    let parsed = Url::parse(raw.trim())
        .map_err(|_| FetchError::Permanent("URL 格式无效，请以 http:// 或 https:// 开头".into()))?;
    validate_url_policy(&parsed, allow_private)?;
    Ok(parsed)
}

pub(super) fn validate_url_policy(url: &Url, allow_private: bool) -> Result<(), FetchError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(FetchError::Permanent(format!(
            "不支持的协议 {}，仅允许 http 与 https",
            url.scheme()
        )));
    }
    let clean = url
        .host_str()
        .ok_or_else(|| FetchError::Permanent("URL 缺少主机名".into()))?
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if is_blocked_metadata_host(&clean) {
        return Err(FetchError::Permanent("禁止访问云元数据与链路本地地址".into()));
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        if is_globally_blocked_ip(ip) {
            return Err(FetchError::Permanent("禁止访问云元数据与链路本地地址".into()));
        }
        if !allow_private && is_non_public_ip(ip) {
            return Err(FetchError::Permanent("禁止公网源跳转至内网或回环地址".into()));
        }
    } else if !allow_private && is_localhost_name(&clean) {
        return Err(FetchError::Permanent("禁止公网源跳转至回环地址".into()));
    }
    Ok(())
}

pub(super) async fn classify_origin_private(url: &Url, has_proxy: bool) -> Result<bool, FetchError> {
    let clean = url
        .host_str()
        .ok_or_else(|| FetchError::Permanent("URL 缺少主机名".into()))?
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(is_non_public_ip(ip));
    }
    if is_localhost_name(&clean)
        || !clean.contains('.')
        || clean.ends_with(".local")
        || clean.ends_with(".lan")
        || clean.ends_with(".home.arpa")
        || clean.ends_with(".internal")
    {
        return Ok(true);
    }
    if has_proxy {
        return Ok(false);
    }
    let resolved = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((clean.as_str(), 0)),
    )
    .await;
    if let Ok(Ok(addrs)) = resolved {
        let mut saw_raw = false;
        let mut saw_allowed = false;
        let mut all_private = true;
        for sa in addrs {
            saw_raw = true;
            let ip = sa.ip();
            if is_globally_blocked_ip(ip) {
                continue;
            }
            saw_allowed = true;
            all_private &= is_non_public_ip(ip);
        }
        if saw_raw && !saw_allowed {
            return Err(FetchError::Permanent("禁止访问云元数据与链路本地地址".into()));
        }
        if saw_allowed {
            return Ok(all_private);
        }
    }
    Ok(false)
}

fn is_blocked_metadata_host(h: &str) -> bool {
    matches!(h, "metadata.google.internal" | "metadata.goog" | "metadata" | "instance-data")
}

fn is_localhost_name(h: &str) -> bool {
    h == "localhost" || h.ends_with(".localhost")
}

fn is_globally_blocked_ip(ip: IpAddr) -> bool {
    const AWS_V6_IMDS: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0 || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() || o == [100, 100, 100, 200]
        }
        IpAddr::V6(v6) => {
            v6.to_ipv4_mapped().map_or_else(
                || v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80 || v6 == AWS_V6_IMDS,
                |v4| is_globally_blocked_ip(IpAddr::V4(v4)),
            )
        }
    }
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    if is_globally_blocked_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback() || v4.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64) || v4.is_documentation()
        }
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
            |v4| is_non_public_ip(IpAddr::V4(v4)),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_all_cloud_metadata_and_enforces_public_vs_private_ssrf_policy() {
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/",
            "http://[fe80::1]/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://metadata.google.internal/",
            "http://0.1.2.3/",
            "ftp://example.com/rss",
        ] {
            assert!(validate_http_url(bad).is_err(), "should block {bad}");
        }
        assert!(validate_http_url("http://rsshub:1200/telegram/channel/test").is_ok());
        assert!(validate_http_url("http://127.0.0.1:1200/rss").is_ok());

        let priv_target = Url::parse("http://172.17.0.1:2375/info").unwrap();
        assert!(validate_url_policy(&priv_target, false).is_err());
        assert!(validate_url_policy(&priv_target, true).is_ok());
        assert!(validate_url_policy(&Url::parse("http://sub.localhost./").unwrap(), false).is_err());
    }
}

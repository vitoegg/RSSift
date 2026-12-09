pub mod matcher;
mod parse;
mod security;

pub use security::validate_http_url;

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{
    CONTENT_TYPE, ETAG, HeaderMap, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, LOCATION,
    RETRY_AFTER,
};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};

use parse::{
    MAX_SUMMARY_CHARS, clean_text, decode_to_utf8, discover_feed_links, is_likely_html,
    parse_feed_bytes, siphash128_hex,
};
use security::{
    SafeDnsResolver, classify_origin_private, collect_proxy_hosts, parse_and_validate_url,
    validate_url_policy,
};

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const USER_AGENT: &str =
    concat!("RSSift/", env!("CARGO_PKG_VERSION"), " (+https://github.com/vitoegg/RSSift)");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeedCandidate {
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone)]
pub struct FeedItem {
    pub key: String,
    pub title: String,
    pub link: String,
    pub raw_body: String,
    pub body_is_html: bool,
    pub categories: Vec<String>,
}

impl FeedItem {
    pub fn clean_body(&self) -> String {
        clean_text(&self.raw_body, self.body_is_html, MAX_SUMMARY_CHARS)
    }
}

#[derive(Debug, Clone)]
pub struct ParsedFeed {
    pub final_url: String,
    pub permanent_url: Option<String>,
    pub title: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub body_hash: String,
    pub items: Vec<FeedItem>,
}

#[derive(Debug, Clone)]
pub enum FetchOutcome {
    NotModified {
        etag: Option<String>,
        last_modified: Option<String>,
        permanent_url: Option<String>,
    },
    Updated(ParsedFeed),
}

#[derive(Debug, Clone)]
pub enum DiscoveryOutcome {
    Feed(ParsedFeed),
    Candidates {
        candidates: Vec<FeedCandidate>,
        origin_is_private: bool,
    },
}

#[derive(Debug)]
pub enum FetchError {
    RetryAfter(u64, String),
    Permanent(String),
    Transient(String),
}

impl FetchError {
    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::RetryAfter(secs, _) => Some(*secs),
            _ => None,
        }
    }

    pub fn is_permanent(&self) -> bool {
        matches!(self, Self::Permanent(_))
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RetryAfter(_, m) | Self::Permanent(m) | Self::Transient(m) => f.write_str(m),
        }
    }
}

struct RawResponse {
    final_url: String,
    permanent_url: Option<String>,
    origin_is_private: bool,
    etag: Option<String>,
    last_modified: Option<String>,
    content_type: Option<String>,
    body: Option<Vec<u8>>,
}

#[derive(Clone)]
pub struct Fetcher {
    public_client: Client,
    private_client: Client,
    has_proxy: bool,
}

impl Fetcher {
    pub fn new() -> Result<Self, String> {
        let proxy_hosts = Arc::new(collect_proxy_hosts());
        let has_proxy = !proxy_hosts.is_empty();
        let build = |allow_private: bool| -> Result<Client, String> {
            let (connect_secs, read_secs, total_secs) = if allow_private {
                (5, 55, 60)
            } else {
                (8, 15, 25)
            };
            Client::builder()
                .user_agent(USER_AGENT)
                .timeout(Duration::from_secs(total_secs))
                .connect_timeout(Duration::from_secs(connect_secs))
                .read_timeout(Duration::from_secs(read_secs))
                .pool_max_idle_per_host(2)
                .pool_idle_timeout(Duration::from_secs(20))
                .redirect(reqwest::redirect::Policy::none())
                .dns_resolver(Arc::new(SafeDnsResolver {
                    allow_private,
                    proxy_hosts: Arc::clone(&proxy_hosts),
                }))
                .build()
                .map_err(|e| format!("failed to build HTTP client: {e}"))
        };
        Ok(Self { public_client: build(false)?, private_client: build(true)?, has_proxy })
    }

    pub async fn fetch_feed(
        &self,
        url: &str,
        etag: Option<&str>,
        last_modified: Option<&str>,
        prev_body_hash: Option<&str>,
    ) -> Result<FetchOutcome, FetchError> {
        self.fetch_feed_with_policy(url, etag, last_modified, prev_body_hash, None).await
    }

    pub async fn fetch_feed_with_policy(
        &self,
        url: &str,
        etag: Option<&str>,
        last_modified: Option<&str>,
        prev_body_hash: Option<&str>,
        force_private: Option<bool>,
    ) -> Result<FetchOutcome, FetchError> {
        let raw = self.fetch_raw(url, etag, last_modified, force_private).await?;
        let Some(bytes) = raw.body else {
            return Ok(FetchOutcome::NotModified {
                etag: raw.etag,
                last_modified: raw.last_modified,
                permanent_url: raw.permanent_url,
            });
        };
        let body_hash = siphash128_hex(&bytes);
        if prev_body_hash == Some(body_hash.as_str()) {
            return Ok(FetchOutcome::NotModified {
                etag: raw.etag,
                last_modified: raw.last_modified,
                permanent_url: raw.permanent_url,
            });
        }
        let parsed = decode_and_parse_blocking(
            bytes,
            raw.content_type,
            raw.final_url,
            raw.permanent_url,
            raw.etag,
            raw.last_modified,
            body_hash,
        )
        .await?;
        Ok(FetchOutcome::Updated(parsed))
    }

    pub async fn discover_or_fetch(&self, url: &str) -> Result<DiscoveryOutcome, FetchError> {
        let raw = self.fetch_raw(url, None, None, None).await?;
        let bytes = raw.body.ok_or_else(|| FetchError::Transient("源未返回内容".into()))?;
        let body_hash = siphash128_hex(&bytes);
        let origin_is_private = raw.origin_is_private;

        let sniffed = tokio::task::spawn_blocking(move || -> Result<DiscoveryOutcome, FetchError> {
            let utf8 = decode_to_utf8(bytes, raw.content_type.as_deref());
            let looks_html = is_likely_html(raw.content_type.as_deref(), &utf8);
            if !looks_html {
                match parse_feed_bytes(&utf8, &raw.final_url, raw.permanent_url.clone(), raw.etag.clone(), raw.last_modified.clone(), body_hash.clone()) {
                    Ok(feed) => return Ok(DiscoveryOutcome::Feed(feed)),
                    Err(err) => {
                        let cands = discover_feed_links(&String::from_utf8_lossy(&utf8), &raw.final_url, origin_is_private);
                        return if cands.is_empty() {
                            Err(err)
                        } else {
                            Ok(DiscoveryOutcome::Candidates { candidates: cands, origin_is_private })
                        };
                    }
                }
            }
            let cands = discover_feed_links(&String::from_utf8_lossy(&utf8), &raw.final_url, origin_is_private);
            if !cands.is_empty() {
                return Ok(DiscoveryOutcome::Candidates { candidates: cands, origin_is_private });
            }
            parse_feed_bytes(&utf8, &raw.final_url, raw.permanent_url, raw.etag, raw.last_modified, body_hash)
                .map(DiscoveryOutcome::Feed)
                .map_err(|_| FetchError::Transient("页面未发现 RSS、Atom 或 JSON Feed 订阅链接".into()))
        })
        .await
        .map_err(|e| FetchError::Transient(format!("解析任务异常：{e}")))??;

        if let DiscoveryOutcome::Candidates { ref candidates, origin_is_private } = sniffed
            && candidates.len() == 1
        {
            let raw2 = self.fetch_raw(&candidates[0].url, None, None, Some(origin_is_private)).await?;
            if let Some(b2) = raw2.body {
                let h2 = siphash128_hex(&b2);
                let feed = decode_and_parse_blocking(
                    b2, raw2.content_type, raw2.final_url, raw2.permanent_url, raw2.etag, raw2.last_modified, h2,
                )
                .await?;
                return Ok(DiscoveryOutcome::Feed(feed));
            }
        }
        Ok(sniffed)
    }

    async fn fetch_raw(
        &self,
        raw_url: &str,
        etag: Option<&str>,
        last_modified: Option<&str>,
        force_private: Option<bool>,
    ) -> Result<RawResponse, FetchError> {
        let mut current = parse_and_validate_url(raw_url, true)?;
        let origin_is_private = match force_private {
            Some(v) => v,
            None => classify_origin_private(&current, self.has_proxy).await?,
        };
        if !origin_is_private {
            validate_url_policy(&current, false)?;
        }
        let client = if origin_is_private { &self.private_client } else { &self.public_client };

        let mut visited = HashSet::from([current.as_str().to_string()]);
        let (mut all_perm, mut redirected) = (true, false);

        for hop in 0..=MAX_REDIRECTS {
            let mut req = client.get(current.as_str()).header(
                "Accept",
                "application/rss+xml, application/atom+xml, application/feed+json, application/xml, text/xml, text/html;q=0.8, */*;q=0.5",
            );
            if hop == 0 {
                if let Some(tag) = etag { req = req.header(IF_NONE_MATCH, tag); }
                if let Some(lm) = last_modified { req = req.header(IF_MODIFIED_SINCE, lm); }
            }

            let resp = req.send().await.map_err(|e| {
                let msg = e.without_url().to_string();
                if msg.contains("SSRF") || msg.contains("blocked") {
                    FetchError::Permanent(format!("请求被安全策略拦截：{msg}"))
                } else {
                    FetchError::Transient(format!("请求失败：{msg}"))
                }
            })?;

            let status = resp.status();
            let resp_etag = header_str(resp.headers(), ETAG);
            let resp_lm = header_str(resp.headers(), LAST_MODIFIED);

            if status == StatusCode::NOT_MODIFIED {
                let permanent_url = (redirected && all_perm).then(|| current.as_str().to_string());
                return Ok(RawResponse {
                    final_url: current.into(),
                    permanent_url,
                    origin_is_private,
                    etag: resp_etag,
                    last_modified: resp_lm,
                    content_type: None,
                    body: None,
                });
            }

            if matches!(
                status,
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            ) {
                if hop >= MAX_REDIRECTS {
                    return Err(FetchError::Transient("重定向次数过多".into()));
                }
                let loc = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| FetchError::Transient("重定向缺少 Location 头".into()))?;
                let next = current
                    .join(loc.trim())
                    .map_err(|_| FetchError::Permanent("重定向目标 URL 无效".into()))?;
                if current.scheme() == "https" && next.scheme() == "http" {
                    return Err(FetchError::Permanent("禁止从 HTTPS 降级重定向至 HTTP".into()));
                }
                validate_url_policy(&next, origin_is_private)?;
                if !visited.insert(next.as_str().to_string()) {
                    return Err(FetchError::Transient("检测到重定向循环".into()));
                }
                all_perm &= matches!(status, StatusCode::MOVED_PERMANENTLY | StatusCode::PERMANENT_REDIRECT);
                redirected = true;
                current = next;
                continue;
            }

            let permanent_url = (redirected && all_perm).then(|| current.as_str().to_string());
            if !status.is_success() {
                let code = status.as_u16();
                let msg = format!("HTTP {code}");
                return Err(if matches!(code, 429 | 503) {
                    if let Some(ra) = parse_retry_after(resp.headers()) {
                        FetchError::RetryAfter(ra, msg)
                    } else {
                        FetchError::Transient(msg)
                    }
                } else if matches!(code, 404 | 410) {
                    FetchError::Permanent(msg)
                } else {
                    FetchError::Transient(msg)
                });
            }

            let content_type = header_str(resp.headers(), CONTENT_TYPE);
            let body = read_capped_body(resp).await?;
            return Ok(RawResponse {
                final_url: current.into(),
                permanent_url,
                origin_is_private,
                etag: resp_etag,
                last_modified: resp_lm,
                content_type,
                body: Some(body),
            });
        }
        Err(FetchError::Transient("重定向次数过多".into()))
    }
}

async fn decode_and_parse_blocking(
    bytes: Vec<u8>,
    content_type: Option<String>,
    final_url: String,
    permanent_url: Option<String>,
    etag: Option<String>,
    last_modified: Option<String>,
    body_hash: String,
) -> Result<ParsedFeed, FetchError> {
    tokio::task::spawn_blocking(move || {
        let utf8 = decode_to_utf8(bytes, content_type.as_deref());
        parse_feed_bytes(&utf8, &final_url, permanent_url, etag, last_modified, body_hash)
    })
    .await
    .map_err(|e| FetchError::Transient(format!("解析任务异常：{e}")))?
}

fn header_str(headers: &HeaderMap, name: reqwest::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_retry_after(headers: &HeaderMap) -> Option<u64> {
    header_str(headers, RETRY_AFTER)?
        .parse::<u64>()
        .ok()
        .map(|s| s.clamp(1, 86_400))
}

async fn read_capped_body(mut resp: reqwest::Response) -> Result<Vec<u8>, FetchError> {
    let cap = match resp.content_length() {
        Some(len) if len > MAX_BODY_BYTES as u64 => {
            return Err(FetchError::Transient(format!(
                "响应体过大（{len} 字节，上限 {} MB）",
                MAX_BODY_BYTES / (1024 * 1024)
            )));
        }
        Some(len) => (len as usize).min(128 * 1024),
        None => 0,
    };
    let mut buf = Vec::with_capacity(cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| FetchError::Transient(format!("读取响应失败：{}", e.without_url())))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_BODY_BYTES {
            return Err(FetchError::Transient(format!(
                "响应体超过 {} MB 上限，已中止读取",
                MAX_BODY_BYTES / (1024 * 1024)
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn live_http_tests_body_hash_short_circuit_redirects_429_and_ssrf_block() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let rss = r#"<?xml version="1.0"?><rss version="2.0"><channel><title>Local</title><item><title>Hello</title><link>https://example.com/1</link></item></channel></rss>"#;
        let rss_owned = rss.to_string();

        let srv = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else { break; };
                let rss = rss_owned.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.split_whitespace().nth(1).unwrap_or("/");
                    let req_lower = req.to_ascii_lowercase();
                    let resp = match path {
                        "/rss" if req_lower.contains("if-none-match: \"v1\"") => {
                            "HTTP/1.1 304 Not Modified\r\nETag: \"v2\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        }
                        "/rss" => format!(
                            "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Type: application/rss+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rss}",
                            rss.len()
                        ),
                        "/old" => "HTTP/1.1 301 Moved Permanently\r\nLocation: /rss\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        "/meta" => "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        "/loop" => "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        "/429" => "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 42\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let fetcher = Fetcher::new().unwrap();
        let base = format!("http://{addr}");

        let FetchOutcome::Updated(feed) = fetcher.fetch_feed(&format!("{base}/old"), None, None, None).await.unwrap() else {
            panic!("expected Updated");
        };
        assert_eq!(feed.permanent_url.as_deref(), Some(format!("{base}/rss").as_str()));

        let FetchOutcome::NotModified { etag, .. } = fetcher
            .fetch_feed(&format!("{base}/rss"), Some("\"v1\""), None, None)
            .await
            .unwrap()
        else {
            panic!("expected 304 NotModified");
        };
        assert_eq!(etag.as_deref(), Some("\"v2\""));

        let cached = fetcher
            .fetch_feed(&format!("{base}/rss"), None, None, Some(&feed.body_hash))
            .await
            .unwrap();
        assert!(matches!(cached, FetchOutcome::NotModified { .. }));

        assert!(fetcher.fetch_feed_with_policy(&format!("{base}/rss"), None, None, None, Some(false)).await.unwrap_err().is_permanent());
        assert!(fetcher.fetch_feed(&format!("{base}/meta"), None, None, None).await.unwrap_err().is_permanent());
        assert!(fetcher.fetch_feed(&format!("{base}/loop"), None, None, None).await.is_err());
        let e429 = fetcher.fetch_feed(&format!("{base}/429"), None, None, None).await.unwrap_err();
        assert_eq!(e429.retry_after(), Some(42));
        srv.abort();
    }
}

use std::collections::HashSet;
use std::sync::OnceLock;

use encoding_rs::Encoding;
use regex::Regex;
use siphasher::sip128::{Hasher128, SipHasher24};
use url::Url;

use super::security::validate_url_policy;
use super::{FeedCandidate, FeedItem, FetchError, ParsedFeed};

pub(super) const MAX_SUMMARY_CHARS: usize = 4096;
const MAX_CANDIDATES: usize = 6;
const MAX_CANDIDATE_URL_BYTES: usize = 1024;
const MAX_HEAD_SCAN_BYTES: usize = 64 * 1024;

const TRACKING_PARAMS: &[&str] = &[
    "fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid", "ref_src", "spm",
    "isappinstalled", "nsukey", "igshid", "si", "yclid", "_hsenc", "_hsmi", "mkt_tok",
];

pub(super) fn is_likely_html(content_type: Option<&str>, bytes: &[u8]) -> bool {
    if let Some(ct) = content_type {
        let lower = ct.to_ascii_lowercase();
        if lower.contains("rss") || lower.contains("atom") || lower.contains("feed+json") {
            return false;
        }
        if lower.contains("text/html") || lower.contains("application/xhtml") {
            return true;
        }
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]).to_ascii_lowercase();
    let trimmed = head.trim_start();
    trimmed.starts_with("<!doctype html") || trimmed.starts_with("<html")
}

pub(super) fn decode_to_utf8(mut bytes: Vec<u8>, content_type: Option<&str>) -> Vec<u8> {
    if let Some((enc, bom_len)) = Encoding::for_bom(&bytes) {
        if enc == encoding_rs::UTF_8 {
            bytes.drain(..bom_len);
            return strip_illegal_xml_controls(bytes);
        }
        let mut text = enc.decode(&bytes[bom_len..]).0.into_owned();
        drop(bytes);
        rewrite_xml_prolog_utf8(&mut text);
        return strip_illegal_xml_controls(text.into_bytes());
    }

    let label = content_type
        .and_then(|ct| {
            ct.split(';').skip(1).find_map(|p| {
                let (k, v) = p.trim().split_once('=')?;
                k.trim()
                    .eq_ignore_ascii_case("charset")
                    .then(|| v.trim().trim_matches(|c| c == '"' || c == '\'').to_string())
                    .filter(|s| !s.is_empty())
            })
        })
        .or_else(|| {
            static HEAD_CS: OnceLock<Regex> = OnceLock::new();
            let head = String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]);
            let re = HEAD_CS.get_or_init(|| {
                Regex::new(r#"(?i)(?:<\?xml[^>]*encoding|<meta[^>]*charset)\s*=\s*["']?([a-zA-Z0-9._-]+)"#).unwrap()
            });
            re.captures(&head).map(|c| c[1].to_string())
        });

    let Some(enc) = label.and_then(|l| Encoding::for_label(l.trim().as_bytes())) else {
        return strip_illegal_xml_controls(bytes);
    };
    if enc == encoding_rs::UTF_8 {
        return strip_illegal_xml_controls(bytes);
    }
    let mut text = enc.decode(&bytes).0.into_owned();
    drop(bytes);
    rewrite_xml_prolog_utf8(&mut text);
    strip_illegal_xml_controls(text.into_bytes())
}

fn strip_illegal_xml_controls(mut bytes: Vec<u8>) -> Vec<u8> {
    let is_bad = |b: u8| matches!(b, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F);
    if bytes.iter().any(|&b| is_bad(b)) {
        bytes.retain(|&b| !is_bad(b));
    }
    bytes
}

fn rewrite_xml_prolog_utf8(text: &mut String) {
    static PROLOG_ENC: OnceLock<Regex> = OnceLock::new();
    let limit = text.floor_char_boundary(text.len().min(256));
    let re = PROLOG_ENC.get_or_init(|| {
        Regex::new(r#"(?i)<\?xml[^>]*encoding\s*=\s*["']([^"']+)["']"#).unwrap()
    });
    if let Some(m) = re.captures(&text[..limit]).and_then(|c| c.get(1))
        && !m.as_str().eq_ignore_ascii_case("utf-8")
    {
        let range = m.range();
        text.replace_range(range, "UTF-8");
    }
}

pub(super) fn parse_feed_bytes(
    bytes: &[u8],
    feed_url: &str,
    permanent_url: Option<String>,
    etag: Option<String>,
    last_modified: Option<String>,
    body_hash: String,
) -> Result<ParsedFeed, FetchError> {
    let feed = feed_rs::parser::Builder::new()
        .base_uri(Some(feed_url))
        .id_generator(|_, _, _| String::new())
        .build()
        .parse(bytes)
        .map_err(|e| FetchError::Transient(format!("订阅源解析失败：{e}")))?;

    let feed_base = Url::parse(feed_url).ok();
    let site_url = feed
        .links
        .iter()
        .find(|l| l.rel.as_deref() == Some("alternate") || l.rel.is_none())
        .map(|l| l.href.trim())
        .filter(|s| !s.is_empty())
        .and_then(|h| Url::parse(h).ok().or_else(|| feed_base.as_ref()?.join(h).ok()));
    let base_for_links = site_url.as_ref().or(feed_base.as_ref());

    let fallback_host = feed_base
        .as_ref()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| feed_url.to_string());
    let title: String = feed
        .title
        .as_ref()
        .map(|t| clean_text(&t.content, is_html_subty(t.content_type.subty().as_str()), 512))
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_host)
        .chars()
        .take(128)
        .collect();

    let mut items = Vec::with_capacity(feed.entries.len());
    for entry in feed.entries {
        let raw_title = entry
            .title
            .as_ref()
            .map(|t| clean_text(&t.content, is_html_subty(t.content_type.subty().as_str()), 256))
            .unwrap_or_default();
        let raw_link = entry
            .links
            .iter()
            .find(|l| l.rel.as_deref() == Some("alternate") || l.rel.is_none())
            .or_else(|| entry.links.first())
            .map_or("", |l| l.href.trim());
        let link = purify_url(raw_link, base_for_links).unwrap_or_default();

        let (raw_body, body_is_html) = entry
            .summary
            .as_ref()
            .filter(|s| !s.content.trim().is_empty())
            .map(|s| (s.content.as_str(), is_html_subty(s.content_type.subty().as_str())))
            .or_else(|| {
                entry.content.as_ref().and_then(|c| {
                    c.body
                        .as_deref()
                        .filter(|b| !b.trim().is_empty())
                        .map(|b| (b, is_html_subty(c.content_type.subty().as_str())))
                })
            })
            .unwrap_or(("", false));

        let title = if raw_title.is_empty() {
            let fb = clean_text(raw_body, body_is_html, 120);
            if fb.is_empty() { link.clone() } else { fb }
        } else {
            raw_title
        };

        let published_ts = entry.published.or(entry.updated).map(|dt| dt.timestamp());
        let key = compute_item_key(&entry.id, &link, &title, published_ts, raw_body, base_for_links);
        if key.is_empty() || title.is_empty() {
            continue;
        }
        items.push(FeedItem {
            key,
            title,
            link,
            raw_body: raw_body.to_string(),
            body_is_html,
            categories: extract_categories(&entry.categories),
        });
    }

    Ok(ParsedFeed {
        final_url: feed_url.to_string(),
        permanent_url,
        title,
        etag,
        last_modified,
        body_hash,
        items,
    })
}

fn is_html_subty(sub: &str) -> bool {
    sub.eq_ignore_ascii_case("html") || sub.eq_ignore_ascii_case("xhtml")
}

fn extract_categories(categories: &[feed_rs::model::Category]) -> Vec<String> {
    let mut out = Vec::new();
    for cat in categories {
        let raw = cat
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cat.term.trim());
        let lower = raw.to_ascii_lowercase();
        if raw.is_empty() || lower.contains("://") || lower.starts_with("urn:") || lower.starts_with("tag:") {
            continue;
        }
        for piece in raw.split([',', '，', ';', '；']).map(str::trim).filter(|s| !s.is_empty()) {
            if !out.iter().any(|x: &String| x.eq_ignore_ascii_case(piece)) {
                out.push(piece.to_string());
                if out.len() >= 6 {
                    return out;
                }
            }
        }
    }
    out
}

pub(super) fn discover_feed_links(html: &str, base_url: &str, allow_private: bool) -> Vec<FeedCandidate> {
    let Ok(base) = Url::parse(base_url) else {
        return Vec::new();
    };
    let slice = &html[..html.floor_char_boundary(html.len().min(MAX_HEAD_SCAN_BYTES))];
    let lower = slice.to_ascii_lowercase();
    let head = &slice[..lower.find("</head>").unwrap_or(slice.len())];
    let head_lower = &lower[..head.len()];

    let (mut seen, mut out, mut pos) = (HashSet::new(), Vec::new(), 0usize);
    while let Some(rel_pos) = head_lower[pos..].find("<link") {
        let after = pos + rel_pos + 5;
        if head.as_bytes().get(after).is_some_and(|b| !(b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))) {
            pos = after;
            continue;
        }
        let Some(end) = find_tag_end(head, after) else {
            break;
        };
        pos = end + 1;
        let (mut rel, mut mime, mut href, mut title) = ("", "", "", "");
        for (k, v) in parse_html_attrs(&head[after..end]) {
            if k.eq_ignore_ascii_case("rel") { rel = v; }
            else if k.eq_ignore_ascii_case("type") { mime = v; }
            else if k.eq_ignore_ascii_case("href") { href = v; }
            else if k.eq_ignore_ascii_case("title") { title = v; }
        }
        let mime_l = mime.to_ascii_lowercase();
        let is_feed = mime_l.contains("rss+xml") || mime_l.contains("atom+xml") || mime_l.contains("feed+json") || mime_l.contains("rdf+xml");
        if !rel.split_whitespace().any(|r| r.eq_ignore_ascii_case("alternate")) || !is_feed || href.trim().is_empty() {
            continue;
        }
        let href_clean = clean_text(href, false, MAX_CANDIDATE_URL_BYTES);
        let Ok(resolved) = base.join(href_clean.trim()) else {
            continue;
        };
        if validate_url_policy(&resolved, allow_private).is_err() {
            continue;
        }
        let url_str = resolved.to_string();
        if url_str.len() > MAX_CANDIDATE_URL_BYTES || !seen.insert(url_str.clone()) {
            continue;
        }
        let clean_title = clean_text(title, false, 128);
        let display = if clean_title.is_empty() { url_str.chars().take(128).collect() } else { clean_title };
        out.push(FeedCandidate { title: display, url: url_str });
        if out.len() >= MAX_CANDIDATES {
            break;
        }
    }
    out
}

fn find_tag_end(s: &str, mut i: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut quote = 0u8;
    while i < b.len() {
        if quote != 0 {
            if b[i] == quote { quote = 0; }
        } else if matches!(b[i], b'"' | b'\'') {
            quote = b[i];
        } else if b[i] == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_html_attrs(s: &str) -> Vec<(&str, &str)> {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') { i += 1; }
        let ks = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'-' | b'_')) { i += 1; }
        if i == ks { i += 1; continue; }
        let key = &s[ks..i];
        while i < b.len() && b[i].is_ascii_whitespace() { i += 1; }
        if b.get(i) != Some(&b'=') { continue; }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() { i += 1; }
        if i >= b.len() { break; }
        let val = if matches!(b[i], b'"' | b'\'') {
            let q = b[i];
            i += 1;
            let vs = i;
            while i < b.len() && b[i] != q { i += 1; }
            let slice = &s[vs..i];
            if i < b.len() { i += 1; }
            slice
        } else {
            let vs = i;
            while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' { i += 1; }
            &s[vs..i]
        };
        out.push((key, val));
    }
    out
}

fn purify_url(raw: &str, base: Option<&Url>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parsed = Url::parse(trimmed)
        .or_else(|_| base.ok_or(url::ParseError::RelativeUrlWithoutBase)?.join(trimmed))
        .ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if let Some(query) = parsed.query() {
        let is_track = |k: &str| {
            let l = k.to_ascii_lowercase();
            l.starts_with("utm_") || TRACKING_PARAMS.contains(&l.as_str())
        };
        if parsed.query_pairs().any(|(k, _)| is_track(&k)) {
            let kept: Vec<&str> = query
                .split('&')
                .filter(|seg| !seg.is_empty() && !is_track(seg.split('=').next().unwrap_or("")))
                .collect();
            let rebuilt = kept.join("&");
            parsed.set_query((!rebuilt.is_empty()).then_some(rebuilt.as_str()));
        }
    }
    Some(parsed.into())
}

fn compute_item_key(
    id: &str,
    link: &str,
    title: &str,
    published_ts: Option<i64>,
    raw_body: &str,
    base: Option<&Url>,
) -> String {
    let tid = id.trim();
    let raw = if !tid.is_empty() {
        if tid.starts_with("http://") || tid.starts_with("https://") {
            purify_url(tid, base).unwrap_or_else(|| tid.to_string())
        } else {
            tid.to_string()
        }
    } else if !link.trim().is_empty() {
        link.trim().to_string()
    } else {
        let sig = siphash128_hex(&raw_body.as_bytes()[..raw_body.len().min(512)]);
        format!("{title}|{}|{sig}", published_ts.unwrap_or(0))
    };
    if raw.len() <= 128 { raw } else { siphash128_hex(raw.as_bytes()) }
}

pub(super) fn clean_text(raw: &str, is_html: bool, max_chars: usize) -> String {
    if raw.is_empty() || max_chars == 0 {
        return String::new();
    }
    let strip_tags = is_html || has_html_tag(raw);
    let (bytes, mut out, mut emitted, mut pending_sp, mut i) =
        (raw.as_bytes(), String::with_capacity(raw.len().min(max_chars)), 0usize, false, 0usize);

    let push_ch = |ch: char, out: &mut String, emitted: &mut usize, pending_sp: &mut bool| -> bool {
        if ch.is_whitespace() {
            if !out.is_empty() { *pending_sp = true; }
            return true;
        }
        if *pending_sp {
            if *emitted + 1 >= max_chars { return false; }
            out.push(' ');
            *emitted += 1;
            *pending_sp = false;
        }
        if *emitted >= max_chars { return false; }
        out.push(ch);
        *emitted += 1;
        true
    };

    while i < bytes.len() && emitted < max_chars {
        if strip_tags && bytes[i] == b'<' {
            if bytes[i..].starts_with(b"<!--") {
                match raw[i + 4..].find("-->") {
                    Some(rel) => i = i + 4 + rel + 3,
                    None => break,
                }
                if !out.is_empty() { pending_sp = true; }
                continue;
            }
            if let Some(end) = skip_noise_block(raw, i) {
                i = end;
                if !out.is_empty() { pending_sp = true; }
                continue;
            }
            if let Some(tag_end) = find_tag_end(raw, i + 1)
                && bytes.get(i + 1).is_some_and(|&b| {
                    b.is_ascii_alphabetic()
                        || b == b'!'
                        || b == b'?'
                        || (b == b'/' && bytes.get(i + 2).is_some_and(u8::is_ascii_alphabetic))
                })
            {
                i = tag_end + 1;
                if !out.is_empty() { pending_sp = true; }
                continue;
            }
        }
        if bytes[i] == b'&'
            && let Some((ent, consumed)) = decode_entity_at(&raw[i..])
        {
            let ok = match ent {
                DecodedEntity::Static(s) => s.chars().all(|c| push_ch(c, &mut out, &mut emitted, &mut pending_sp)),
                DecodedEntity::Char(c) => push_ch(c, &mut out, &mut emitted, &mut pending_sp),
            };
            if !ok { break; }
            i += consumed;
            continue;
        }
        let ch = raw[i..].chars().next().unwrap();
        if !push_ch(ch, &mut out, &mut emitted, &mut pending_sp) {
            break;
        }
        i += ch.len_utf8();
    }
    out
}

fn has_html_tag(raw: &str) -> bool {
    if !raw.contains('<') {
        return false;
    }
    let lower = raw.to_ascii_lowercase();
    ["</p>", "<br", "<div", "<span", "<a ", "<img", "<script", "<style", "<iframe", "<td", "<li", "<!--"]
        .iter()
        .any(|needle| lower.contains(needle))
}

fn skip_noise_block(raw: &str, start: usize) -> Option<usize> {
    let rest = raw.as_bytes().get(start + 1..)?;
    for tag in ["script", "style", "iframe", "noscript"] {
        let tb = tag.as_bytes();
        if rest.get(..tb.len()).is_some_and(|b| b.eq_ignore_ascii_case(tb))
            && rest.get(tb.len()).is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
        {
            let open_end = find_tag_end(raw, start + 1)?;
            let tail_l = raw[open_end + 1..].to_ascii_lowercase();
            if let Some(rel) = tail_l.find(&format!("</{tag}"))
                && let Some(end) = find_tag_end(raw, open_end + 1 + rel + 2)
            {
                return Some(end + 1);
            }
            return Some(raw.len());
        }
    }
    None
}

enum DecodedEntity {
    Static(&'static str),
    Char(char),
}

fn decode_entity_at(slice: &str) -> Option<(DecodedEntity, usize)> {
    let b = slice.as_bytes();
    let semi = b[1..b.len().min(12)].iter().position(|&c| c == b';')? + 1;
    let ent = match &slice[1..semi] {
        "amp" => DecodedEntity::Static("&"),
        "lt" => DecodedEntity::Static("<"),
        "gt" => DecodedEntity::Static(">"),
        "quot" => DecodedEntity::Static("\""),
        "apos" | "#39" => DecodedEntity::Static("'"),
        "nbsp" => DecodedEntity::Static(" "),
        "hellip" => DecodedEntity::Static("..."),
        "mdash" | "ndash" => DecodedEntity::Static("-"),
        "laquo" => DecodedEntity::Static("«"),
        "raquo" => DecodedEntity::Static("»"),
        "copy" => DecodedEntity::Static("©"),
        other => {
            let code = if let Some(h) = other.strip_prefix("#x").or_else(|| other.strip_prefix("#X")) {
                u32::from_str_radix(h, 16).ok()?
            } else {
                other.strip_prefix('#')?.parse::<u32>().ok()?
            };
            DecodedEntity::Char(char::from_u32(code)?)
        }
    };
    Some((ent, semi + 1))
}

pub(super) fn siphash128_hex(data: &[u8]) -> String {
    use std::hash::Hasher;
    let mut h = SipHasher24::new_with_keys(0x736f_6d65_7073_6575, 0x646f_7261_6e64_6f6d);
    h.write(data);
    let out = h.finish128();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(32);
    for b in out.h1.to_be_bytes().into_iter().chain(out.h2.to_be_bytes()) {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purifies_tracking_params_without_mutating_signed_or_flag_urls() {
        let base = Url::parse("https://example.com/feed.xml").unwrap();
        assert_eq!(
            purify_url("https://Example.COM/post?utm_source=x&id=42&fbclid=abc&Tag=Rust", Some(&base)).unwrap(),
            "https://example.com/post?id=42&Tag=Rust"
        );
        assert_eq!(
            purify_url("https://cdn.example.com/file?flag&sig=a%20b", Some(&base)).unwrap(),
            "https://cdn.example.com/file?flag&sig=a%20b"
        );
        assert_eq!(purify_url("/posts/1?utm_medium=rss", Some(&base)).unwrap(), "https://example.com/posts/1");
    }

    #[test]
    fn decodes_gbk_and_utf16_bom_and_rewrites_prolog() {
        let xml = r#"<?xml version="1.0" encoding="GBK"?><rss version="2.0"><channel><title>测试源</title><item><title>中文标题</title><link>https://example.com/1?utm_source=rss</link><description>正文内容</description></item></channel></rss>"#;
        let utf8 = decode_to_utf8(encoding_rs::GBK.encode(xml).0.into_owned(), Some("application/xml; charset=gbk"));
        let parsed = parse_feed_bytes(&utf8, "https://example.com/rss", None, None, None, "h".into()).unwrap();
        assert_eq!(parsed.title, "测试源");
        assert_eq!(parsed.items[0].link, "https://example.com/1");
        assert_eq!(parsed.items[0].key, "https://example.com/1");

        let mut utf16 = vec![0xFF, 0xFE];
        for u in xml.encode_utf16() { utf16.extend_from_slice(&u.to_le_bytes()); }
        let p16 = parse_feed_bytes(&decode_to_utf8(utf16, None), "https://example.com/rss", None, None, None, "h2".into()).unwrap();
        assert_eq!(p16.title, "测试源");
    }

    #[test]
    fn generates_stable_dedup_key_without_guid_or_date_and_handles_relative_site_url() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>NoGuid</title><link>/</link><item><title>Post A</title><link>/p/1?utm_source=a</link><description></description><content:encoded xmlns:content="http://purl.org/rss/1.0/modules/content/">&lt;td&gt;Apple&lt;/td&gt;&lt;td&gt;Sale&lt;/td&gt;</content:encoded></item><item><title>No Link</title><description>Stable body</description></item></channel></rss>"#;
        let p1 = parse_feed_bytes(xml.as_bytes(), "https://example.com/rss", None, None, None, "h".into()).unwrap();
        let p2 = parse_feed_bytes(xml.replace("utm_source=a", "utm_source=b").as_bytes(), "https://example.com/rss", None, None, None, "h".into()).unwrap();
        assert_eq!(p1.items[0].link, "https://example.com/p/1");
        assert_eq!(p1.items[0].key, p2.items[0].key);
        assert_eq!(p1.items[0].clean_body(), "Apple Sale");
        assert_eq!(p1.items[1].key, p2.items[1].key);
    }

    #[test]
    fn clean_text_protects_plain_generics_and_strips_noise() {
        assert_eq!(clean_text("Vec<String> and a < b > c", false, 200), "Vec<String> and a < b > c");
        assert_eq!(clean_text("<div>Hello <!-- hidden --><script>evil()</script><b>World</b></div>", true, 200), "Hello World");
        assert_eq!(clean_text("<p>价格 <人民币100元</p><测试>", true, 200), "价格 <人民币100元 <测试>");
        assert_eq!(clean_text("Going fast today", false, 200), "Going fast today");
        assert_eq!(clean_text(&"a".repeat(10_000), false, 32).len(), 32);
    }

    #[test]
    fn discovers_alternate_links_in_head_and_blocks_ssrf_targets() {
        let html = r#"<html><head><link rel="alternate" type="application/rss+xml" title="Blog  RSS" href="/feed.xml"><link rel="alternate" type="application/atom+xml" title="Meta" href="http://169.254.169.254/latest"><link rel="alternate" type="application/atom+xml" title="Local" href="http://127.0.0.1:1200/rss"></head><body><link rel="alternate" type="application/rss+xml" href="/ignored.xml"></body></html>"#;
        let found = discover_feed_links(html, "https://example.com/blog/", false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].url, "https://example.com/feed.xml");
        assert_eq!(found[0].title, "Blog RSS");
    }

    #[test]
    fn extracts_categories_and_filters_machine_uris() {
        let rss = br#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>NodeSeek</title><item><title>DMIT &lt;Pro&gt; Sale</title><link>https://nodeseek.com/post-1</link><category>trade</category><category>https://nodeseek.com/cat/trade</category><category>photo-share, vps</category></item></channel></rss>"#;
        let parsed = parse_feed_bytes(rss, "https://nodeseek.com/rss.xml", None, None, None, "h".into()).unwrap();
        assert_eq!(parsed.items[0].title, "DMIT <Pro> Sale");
        assert_eq!(parsed.items[0].categories, vec!["trade", "photo-share", "vps"]);
    }
}

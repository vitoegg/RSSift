use std::borrow::Cow;
use std::fmt::Write;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use url::Url;

use crate::feed::{FeedCandidate, FeedItem};
use crate::store::{RuleRow, SubscriptionView};
use crate::telegram::{ButtonStyle, InlineKeyboardButton, InlineKeyboardMarkup, LinkPreviewOptions};

pub const FEED_PAGE_SIZE: usize = 6;
pub const RULE_PAGE_SIZE: usize = 8;

const MAX_TITLE_UTF16: usize = 220;
const MAX_TAG_CHARS: usize = 20;
const MAX_SOURCE_TAGS: usize = 2;
const MAX_CATEGORY_TAGS: usize = 1;
const MAX_URL_BYTES: usize = 1024;
const MAX_PANEL_UTF16: usize = 3900;

#[derive(Debug)]
pub struct RenderedPush {
    pub html: String,
    pub link_preview_options: LinkPreviewOptions,
}

pub fn render_push_message(source_name: &str, item: &FeedItem) -> RenderedPush {
    let mut html = String::with_capacity(256);
    let raw_title = item.title.trim();
    let title = if raw_title.is_empty() {
        Cow::Borrowed("无标题")
    } else {
        truncate_utf16(raw_title, MAX_TITLE_UTF16)
    };
    let safe_link = is_safe_http_url(&item.link);
    if safe_link {
        html.push_str("<a href=\"");
        push_escaped(&mut html, &item.link, true);
        html.push_str("\"><b>");
        push_escaped(&mut html, &title, false);
        html.push_str("</b></a>");
    } else {
        html.push_str("<b>");
        push_escaped(&mut html, &title, false);
        html.push_str("</b>");
    }

    let source_segments = split_tag_segments(source_name);
    let mut tags: Vec<String> = Vec::with_capacity(MAX_SOURCE_TAGS + MAX_CATEGORY_TAGS);
    for seg in &source_segments {
        if tags.len() >= MAX_SOURCE_TAGS { break; }
        if let Some(tag) = format_hashtag(seg)
            && !tags.iter().any(|t| t.eq_ignore_ascii_case(&tag))
        {
            tags.push(tag);
        }
    }
    let mut cat_tags = 0usize;
    'cats: for cat in &item.categories {
        for seg in split_tag_segments(cat) {
            if cat_tags >= MAX_CATEGORY_TAGS { break 'cats; }
            if let Some(tag) = format_hashtag(seg)
                && !tags.iter().any(|t| t.eq_ignore_ascii_case(&tag))
            {
                tags.push(tag);
                cat_tags += 1;
            }
        }
    }

    if !tags.is_empty() {
        html.push_str("\n\n");
        html.push_str(&tags.join("  "));
    } else if let Some(first) = source_segments.first() {
        let fallback = truncate_utf16(first, 48);
        html.push_str("\n\n");
        push_escaped(&mut html, &fallback, false);
    }

    RenderedPush {
        html,
        link_preview_options: if safe_link { LinkPreviewOptions::small(&item.link) } else { LinkPreviewOptions::disabled() },
    }
}

pub fn render_home_view(subs: &[SubscriptionView], page: usize, notice: Option<&str>) -> (String, InlineKeyboardMarkup) {
    let mem = read_process_rss_label();
    let mut text = String::with_capacity(256);
    if subs.is_empty() {
        let _ = write!(&mut text, "<b>RSSift</b>\n<i>暂无订阅 · {mem}</i>");
    } else {
        let total_rules: i64 = subs.iter().map(|s| s.rule_count).sum();
        let errored = subs.iter().filter(|s| s.fail_count > 0).count();
        let _ = write!(&mut text, "<b>RSSift</b>\n<i>{} 订阅 · {total_rules} 规则 · {mem}", subs.len());
        if errored > 0 { let _ = write!(&mut text, " · {errored} 异常"); }
        text.push_str("</i>");
    }
    append_notice(&mut text, notice, false);

    let total_pages = subs.len().div_ceil(FEED_PAGE_SIZE).max(1);
    let cur = page.min(total_pages - 1);
    let (start, end) = (cur * FEED_PAGE_SIZE, ((cur + 1) * FEED_PAGE_SIZE).min(subs.len()));

    let mut rows = Vec::with_capacity(end - start + 2);
    for sub in &subs[start..end] {
        let name = truncate_utf16(sub.display_name(), 24);
        let label = if sub.fail_count > 0 {
            format!("▲ {name} · 异常")
        } else if sub.rule_count == 0 {
            format!("○ {name} · 待配规则")
        } else {
            format!("● {name} · {} 条", sub.rule_count)
        };
        rows.push(vec![InlineKeyboardButton::callback(label, format!("s:{}:0", sub.id))]);
    }
    if let Some(nav) = build_pagination_row(cur, total_pages, "h") { rows.push(nav); }
    rows.push(vec![
        InlineKeyboardButton::callback_styled("+ 添加订阅", "af", ButtonStyle::Primary),
        InlineKeyboardButton::callback("关闭", "close"),
    ]);
    (text, InlineKeyboardMarkup { inline_keyboard: rows })
}

pub fn render_sub_view(
    sub: &SubscriptionView,
    rules: &[RuleRow],
    page: usize,
    notice: Option<&str>,
) -> (String, InlineKeyboardMarkup) {
    let state = if sub.fail_count > 0 { "▲ 异常" } else if rules.is_empty() { "○ 待配规则" } else { "● 运行中" };
    let mut text = String::with_capacity(512);
    text.push_str("<b>");
    push_escaped(&mut text, &truncate_utf16(sub.display_name(), 64), false);
    text.push_str("</b>\n");
    push_link_or_label(&mut text, &sub.feed_url, &short_url_label(&sub.feed_url));
    let _ = write!(&mut text, " · {state}");

    if let Some(err) = sub.last_error.as_deref() {
        text.push_str("\n<i>⚠ ");
        push_escaped(&mut text, &truncate_utf16(err, 120), false);
        text.push_str("</i>");
    }

    let total_pages = rules.len().div_ceil(RULE_PAGE_SIZE).max(1);
    let cur = page.min(total_pages - 1);
    let (start, end) = (cur * RULE_PAGE_SIZE, ((cur + 1) * RULE_PAGE_SIZE).min(rules.len()));

    if rules.is_empty() {
        text.push_str("\n\n<blockquote><i>暂无规则</i></blockquote>");
    } else {
        if total_pages > 1 {
            let _ = write!(&mut text, "\n\n<i>规则 {} 条 · 第 {}/{} 页</i>\n<blockquote>", rules.len(), cur + 1, total_pages);
        } else {
            text.push_str("\n\n<blockquote>");
        }
        let max_rule_units = ((MAX_PANEL_UTF16.saturating_sub(600)) / RULE_PAGE_SIZE).min(160);
        for (idx, r) in rules[start..end].iter().enumerate() {
            if idx > 0 { text.push('\n'); }
            let _ = write!(&mut text, "<b>{}</b>  <code>", start + idx + 1);
            push_escaped(&mut text, &truncate_utf16(&r.pattern, max_rule_units), false);
            text.push_str("</code>");
        }
        text.push_str("</blockquote>");
    }
    append_notice(&mut text, notice, false);

    let mut rows = Vec::new();
    for (ci, chunk) in rules[start..end].chunks(4).enumerate() {
        rows.push(
            chunk
                .iter()
                .enumerate()
                .map(|(oi, r)| {
                    let num = start + ci * 4 + oi + 1;
                    InlineKeyboardButton::callback(format!("✕ {num}"), format!("rm:{}:{}:{cur}:{num}", sub.id, r.id))
                })
                .collect(),
        );
    }
    if let Some(nav) = build_pagination_row(cur, total_pages, &format!("s:{}", sub.id)) { rows.push(nav); }
    rows.push(vec![
        InlineKeyboardButton::callback_styled("+ 添加规则", format!("ar:{}:{cur}", sub.id), ButtonStyle::Primary),
        InlineKeyboardButton::callback_styled("删除订阅", format!("ds:{}:{cur}", sub.id), ButtonStyle::Danger),
    ]);
    rows.push(vec![InlineKeyboardButton::callback("← 返回", "h:0")]);
    (text, InlineKeyboardMarkup { inline_keyboard: rows })
}

pub fn render_delete_confirm_view(sub: &SubscriptionView, page: usize) -> (String, InlineKeyboardMarkup) {
    let mut text = String::with_capacity(256);
    text.push_str("<b>删除订阅</b>\n\n<blockquote><b>");
    push_escaped(&mut text, &truncate_utf16(sub.display_name(), 64), false);
    text.push_str("</b>\n");
    push_link_or_label(&mut text, &sub.feed_url, &short_url_label(&sub.feed_url));
    let _ = write!(&mut text, " · {} 规则</blockquote>", sub.rule_count);
    let kb = InlineKeyboardMarkup {
        inline_keyboard: vec![vec![
            InlineKeyboardButton::callback_styled("确认删除", format!("cds:{}", sub.id), ButtonStyle::Danger),
            InlineKeyboardButton::callback("取消", format!("s:{}:{page}", sub.id)),
        ]],
    };
    (text, kb)
}

pub fn render_add_feed_view(notice: Option<&str>) -> (String, InlineKeyboardMarkup) {
    let mut text = String::from("<b>添加订阅</b>\n\n<blockquote>发送 RSS 订阅地址\n<code>https://example.com/rss.xml</code></blockquote>");
    append_notice(&mut text, notice, true);
    (text, InlineKeyboardMarkup { inline_keyboard: vec![vec![InlineKeyboardButton::callback("取消", "h:0")]] })
}

pub fn render_add_rules_view(feed_name: &str, sub_id: i64, page: usize, notice: Option<&str>) -> (String, InlineKeyboardMarkup) {
    let mut text = String::with_capacity(320);
    text.push_str("<b>添加规则</b> · ");
    push_escaped(&mut text, &truncate_utf16(feed_name, 40), false);
    text.push_str("\n\n<i>支持快捷规则或正则规则</i>\n\n<blockquote><b>快捷</b>  <code>+apple|orange+sale-ad</code>\n<b>正则</b>  <code>^(?=.*(apple|orange))(?=.*sale)(?!.*ad)</code></blockquote>");
    append_notice(&mut text, notice, false);
    (text, InlineKeyboardMarkup { inline_keyboard: vec![vec![InlineKeyboardButton::callback("取消", format!("s:{sub_id}:{page}"))]] })
}

pub fn render_pick_feed_view(candidates: &[FeedCandidate]) -> (String, InlineKeyboardMarkup) {
    let mut text = String::with_capacity(320);
    let _ = write!(&mut text, "<b>选择订阅源</b> · {} 个\n\n<blockquote>", candidates.len());
    let mut rows = Vec::with_capacity(candidates.len() + 1);
    for (i, c) in candidates.iter().enumerate() {
        if i > 0 { text.push('\n'); }
        let _ = write!(&mut text, "<b>{}</b>  ", i + 1);
        push_link_or_label(&mut text, &c.url, &truncate_utf16(&c.title, 44));
        rows.push(vec![InlineKeyboardButton::callback(format!("{}. {}", i + 1, truncate_utf16(&c.title, 36)), format!("pf:{i}"))]);
    }
    text.push_str("</blockquote>");
    rows.push(vec![InlineKeyboardButton::callback("取消", "h:0")]);
    (text, InlineKeyboardMarkup { inline_keyboard: rows })
}

pub fn render_loading_view(url: &str) -> (String, InlineKeyboardMarkup) {
    let mut text = String::from("<b>识别订阅源…</b>\n<code>");
    push_escaped(&mut text, &truncate_utf16(url, 96), false);
    text.push_str("</code>");
    (text, InlineKeyboardMarkup { inline_keyboard: Vec::new() })
}

fn append_notice(text: &mut String, notice: Option<&str>, warn_prefix: bool) {
    if let Some(n) = notice {
        text.push_str(if warn_prefix { "\n\n<i>⚠ " } else { "\n\n<i>" });
        push_escaped(text, &truncate_utf16(n, 200), false);
        text.push_str("</i>");
    }
}

fn push_link_or_label(out: &mut String, url: &str, label: &str) {
    if is_safe_http_url(url) {
        out.push_str("<a href=\"");
        push_escaped(out, url, true);
        out.push_str("\">");
        push_escaped(out, label, false);
        out.push_str("</a>");
    } else {
        push_escaped(out, label, false);
    }
}

fn build_pagination_row(cur: usize, total: usize, prefix: &str) -> Option<Vec<InlineKeyboardButton>> {
    if total <= 1 {
        return None;
    }
    let mut nav = Vec::with_capacity(3);
    if cur > 0 { nav.push(InlineKeyboardButton::callback("← 上页", format!("{prefix}:{}", cur - 1))); }
    nav.push(InlineKeyboardButton::callback(format!("{}/{}", cur + 1, total), format!("{prefix}:{cur}")));
    if cur + 1 < total { nav.push(InlineKeyboardButton::callback("下页 →", format!("{prefix}:{}", cur + 1))); }
    Some(nav)
}

fn short_url_label(url: &str) -> Cow<'_, str> {
    let s = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).unwrap_or(url).trim_end_matches('/');
    truncate_utf16(s, 44)
}

fn is_safe_http_url(url: &str) -> bool {
    url.len() <= MAX_URL_BYTES
        && !url.chars().any(|c| c.is_control() || c.is_whitespace())
        && Url::parse(url).ok().is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
}

fn push_escaped(out: &mut String, s: &str, quotes: bool) {
    out.reserve(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if quotes => out.push_str("&quot;"),
            '\'' if quotes => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
}

fn truncate_utf16(s: &str, max_units: usize) -> Cow<'_, str> {
    if max_units == 0 { return Cow::Borrowed(""); }
    let (budget, mut units, mut cut) = (max_units.saturating_sub(1), 0usize, 0usize);
    for (idx, ch) in s.char_indices() {
        let u = ch.len_utf16();
        if units + u <= budget { cut = idx + ch.len_utf8(); }
        units += u;
        if units > max_units {
            let mut out = s[..cut].trim_end().to_string();
            out.push('…');
            return Cow::Owned(out);
        }
    }
    Cow::Borrowed(s)
}

fn split_tag_segments(raw: &str) -> Vec<&str> {
    let t = raw.trim();
    if t.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(3);
    let mut seg_start = 0usize;
    let mut prev: Option<char> = None;
    let mut iter = t.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        let next = iter.peek().map(|&(_, c)| c);
        let is_sep = match ch {
            '|' | '/' | '—' | '–' => true,
            '-' => match (prev, next) {
                (Some(p), Some(n)) => {
                    (p.is_whitespace() && n.is_whitespace()) || !p.is_ascii() || !n.is_ascii()
                }
                _ => false,
            },
            _ => false,
        };
        if is_sep {
            let part = t[seg_start..idx].trim();
            if !part.is_empty() {
                out.push(part);
            }
            seg_start = idx + ch.len_utf8();
        }
        prev = Some(ch);
    }
    let tail = t[seg_start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn format_hashtag(raw: &str) -> Option<String> {
    let stripped = raw.trim().trim_start_matches('#');
    if stripped.is_empty() { return None; }
    let (mut out, mut chars, mut all_num, mut tok) = (String::with_capacity(stripped.len().min(32) + 1), 0usize, true, String::new());
    out.push('#');

    let flush = |tok: &mut String, dest: &mut String, chars: &mut usize, all_num: &mut bool| -> bool {
        if tok.is_empty() { return true; }
        let cap_first = tok.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        let mut did_cap = false;
        for ch in tok.chars() {
            *chars += 1;
            if *chars > MAX_TAG_CHARS { return false; }
            if !ch.is_numeric() { *all_num = false; }
            if cap_first && !did_cap && ch.is_ascii_lowercase() {
                dest.push(ch.to_ascii_uppercase());
                did_cap = true;
            } else {
                dest.push(ch);
            }
        }
        tok.clear();
        true
    };

    for ch in stripped.chars() {
        if ch.is_alphanumeric() { tok.push(ch); }
        else if !flush(&mut tok, &mut out, &mut chars, &mut all_num) { return None; }
    }
    if !flush(&mut tok, &mut out, &mut chars, &mut all_num) || chars == 0 || all_num {
        return None;
    }
    Some(out)
}

fn read_process_rss_label() -> String {
    static CACHE: OnceLock<Mutex<(Instant, String)>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| {
        Mutex::new((Instant::now().checked_sub(Duration::from_secs(60)).unwrap_or_else(Instant::now), String::new()))
    });
    let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
    if g.0.elapsed() < Duration::from_secs(10) && !g.1.is_empty() {
        return g.1.clone();
    }
    let label = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("VmRSS:")?
                    .split_whitespace()
                    .next()?
                    .parse::<f64>()
                    .ok()
                    .map(|kb| format!("{:.1} MB", kb / 1024.0))
            })
        })
        .unwrap_or_else(|| "轻量运行".to_string());
    g.0 = Instant::now();
    g.1 = label.clone();
    label
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_item(cats: Vec<&str>) -> FeedItem {
        FeedItem {
            key: "1".into(),
            title: "DMIT <CN2> & 年付补货".into(),
            link: "https://example.com/post?a=1&b=\"2\"".into(),
            raw_body: String::new(),
            body_is_html: false,
            categories: cats.into_iter().map(String::from).collect(),
        }
    }

    #[test]
    fn formats_hashtags_rejects_fullwidth_digits_and_splits_tag_segments() {
        assert_eq!(format_hashtag("NodeSeek").as_deref(), Some("#NodeSeek"));
        assert_eq!(format_hashtag("trade").as_deref(), Some("#Trade"));
        assert_eq!(format_hashtag("photo-share").as_deref(), Some("#PhotoShare"));
        assert_eq!(format_hashtag("macOS").as_deref(), Some("#macOS"));
        assert_eq!(format_hashtag("2026"), None);
        assert_eq!(format_hashtag("１２３４"), None);
        assert_eq!(format_hashtag("²³"), None);
        assert_eq!(format_hashtag("这是一段超过二十个字符的伪分类句子说明文本内容"), None);
        assert_eq!(split_tag_segments("V2EX | 创意社区 - 首页"), vec!["V2EX", "创意社区", "首页"]);
        assert_eq!(split_tag_segments("V2EX-最新主题"), vec!["V2EX", "最新主题"]);
        assert_eq!(split_tag_segments("少数派-Tech"), vec!["少数派", "Tech"]);
        assert_eq!(split_tag_segments("科技/数码"), vec!["科技", "数码"]);
        assert_eq!(split_tag_segments("Wi-Fi Alliance"), vec!["Wi-Fi Alliance"]);
        assert_eq!(split_tag_segments("rust-lang"), vec!["rust-lang"]);
    }

    #[test]
    fn renders_push_with_two_source_tags_one_category_and_strict_url_validation() {
        let r = render_push_message("NodeSeek - VPS 社区", &sample_item(vec!["trade", "photo-share", "vps"]));
        assert_eq!(
            r.html,
            "<a href=\"https://example.com/post?a=1&amp;b=&quot;2&quot;\"><b>DMIT &lt;CN2&gt; &amp; 年付补货</b></a>\n\n#NodeSeek  #VPS社区  #Trade"
        );
        assert!(!r.link_preview_options.is_disabled);

        let rv = render_push_message("V2EX-最新主题", &sample_item(vec!["宽带症候群", "分享"]));
        assert!(rv.html.ends_with("\n\n#V2EX  #最新主题  #宽带症候群"), "{}", rv.html);

        let rc = render_push_message("V2EX", &sample_item(vec!["V2EX-宽带症候群"]));
        assert!(rc.html.ends_with("\n\n#V2EX  #宽带症候群"), "{}", rc.html);

        let rs = render_push_message("NodeSeek", &sample_item(vec!["科技/数码", "photo-share"]));
        assert!(rs.html.ends_with("\n\n#NodeSeek  #科技"), "{}", rs.html);

        let rn = render_push_message("NodeSeek", &sample_item(vec!["photo-share", "trade"]));
        assert!(rn.html.ends_with("\n\n#NodeSeek  #PhotoShare"), "{}", rn.html);

        let rw = render_push_message("Wi-Fi", &sample_item(vec!["tech", "news"]));
        assert!(rw.html.ends_with("\n\n#WiFi  #Tech"), "{}", rw.html);

        let rd = render_push_message("V2EX-宽带症候群", &sample_item(vec!["宽带症候群", "程序员"]));
        assert!(rd.html.ends_with("\n\n#V2EX  #宽带症候群  #程序员"), "{}", rd.html);

        let bad = FeedItem { key: "2".into(), title: "   ".into(), link: "https://".into(), raw_body: String::new(), body_is_html: false, categories: vec![] };
        let rb = render_push_message("", &bad);
        assert_eq!(rb.html, "<b>无标题</b>");
        assert!(rb.link_preview_options.is_disabled);
    }

    #[test]
    fn overlong_feed_url_renders_without_href_so_delete_confirm_never_breaks() {
        let sub = SubscriptionView {
            id: 1, feed_url: format!("https://example.com/{}", "a".repeat(2000)),
            feed_title: "LongUrl".into(), fail_count: 0, last_error: None, rule_count: 1,
        };
        assert!(!render_delete_confirm_view(&sub, 0).0.contains("<a href="));
    }

    #[test]
    fn utf16_truncation_borrows_short_and_handles_emojis() {
        assert!(matches!(truncate_utf16("hello", 10), Cow::Borrowed("hello")));
        let t = truncate_utf16("🚀🔥🎉测试文本内容", 7);
        assert!(t.encode_utf16().count() <= 7 && t.ends_with('…'));
    }
}

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{error, info, warn};
use url::Url;

use crate::feed::matcher::CompiledRuleSet;
use crate::feed::{FetchOutcome, Fetcher, ParsedFeed};
use crate::store::{FeedRow, FeedSubscriber, FetchSuccessUpdate, Store};
use crate::telegram::render::render_push_message;
use crate::telegram::{SendMessageParams, TelegramClient};

const MAX_FETCH_CONCURRENCY: usize = 3;
const MAX_PER_HOST: usize = 2;
const MAX_PUSH_CONCURRENCY: usize = 2;
const SEEN_TTL_DAYS: i64 = 30;
const BURST_SILENT_THRESHOLD: usize = 3;
const PANEL_IDLE_TTL_SECS: i64 = 300;
const PANEL_PUSH_YIELD_SECS: i64 = 60;
const RULE_CACHE_BUDGET_BYTES: usize = 4 << 20;

#[derive(Default)]
struct PollSummary {
    checked: usize,
    not_modified: usize,
    failed: usize,
    pushed: usize,
}

struct CachedEntry {
    version: u64,
    bytes: usize,
    last_used: u64,
    compiled: Arc<CompiledRuleSet>,
}

#[derive(Default)]
struct RuleCache {
    entries: HashMap<i64, CachedEntry>,
    total_bytes: usize,
    tick: u64,
}

impl RuleCache {
    fn get(&mut self, sub_id: i64, ver: u64) -> Option<Arc<CompiledRuleSet>> {
        let e = self.entries.get_mut(&sub_id)?;
        if e.version != ver { return None; }
        self.tick = self.tick.wrapping_add(1);
        e.last_used = self.tick;
        Some(Arc::clone(&e.compiled))
    }

    fn insert(&mut self, sub_id: i64, version: u64, compiled: Arc<CompiledRuleSet>) {
        let bytes = compiled.approx_bytes();
        if let Some(old) = self.entries.remove(&sub_id) {
            self.total_bytes = self.total_bytes.saturating_sub(old.bytes);
        }
        while self.total_bytes.saturating_add(bytes) > RULE_CACHE_BUDGET_BYTES && !self.entries.is_empty() {
            let Some((&victim, _)) = self.entries.iter().min_by_key(|(_, v)| v.last_used) else { break; };
            if let Some(rm) = self.entries.remove(&victim) {
                self.total_bytes = self.total_bytes.saturating_sub(rm.bytes);
            }
        }
        self.tick = self.tick.wrapping_add(1);
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.entries.insert(sub_id, CachedEntry { version, bytes, last_used: self.tick, compiled });
    }
}

pub struct Scheduler {
    interval_secs: u64,
    store: Store,
    fetcher: Fetcher,
    telegram: TelegramClient,
    rule_cache: Arc<Mutex<RuleCache>>,
}

impl Scheduler {
    pub fn new(interval_secs: u64, store: Store, fetcher: Fetcher, telegram: TelegramClient) -> Self {
        Self { interval_secs, store, fetcher, telegram, rule_cache: Arc::new(Mutex::new(RuleCache::default())) }
    }

    pub async fn run_loop(self, mut shutdown_rx: watch::Receiver<bool>) {
        let mut last_prune = 0i64;
        let mut interval = tokio::time::interval(Duration::from_secs((self.interval_secs / 3).clamp(5, 30)));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        while !*shutdown_rx.borrow() {
            tokio::select! {
                _ = interval.tick() => {
                    if *shutdown_rx.borrow() { break; }
                    let s = self.poll_due(&mut shutdown_rx).await;
                    if s.checked > 0 || s.pushed > 0 || s.failed > 0 {
                        info!(checked = s.checked, not_modified = s.not_modified, failed = s.failed, pushed = s.pushed, "poll cycle finished");
                    }
                    if *shutdown_rx.borrow() { break; }

                    let now = crate::unix_now();
                    self.cleanup_idle_panels(now, &shutdown_rx).await;
                    if !*shutdown_rx.borrow() && now.saturating_sub(last_prune) >= 86_400 {
                        let cutoff = now.saturating_sub(SEEN_TTL_DAYS.saturating_mul(86_400));
                        let store = self.store.clone();
                        match tokio::task::spawn_blocking(move || -> Result<usize, String> {
                            let n = store.prune_seen(cutoff)?;
                            let _ = store.maintain_db();
                            Ok(n)
                        }).await {
                            Ok(Ok(pruned)) => {
                                if pruned > 0 { info!(pruned, "pruned expired seen entries"); }
                                last_prune = now;
                            }
                            Ok(Err(e)) => warn!("failed to prune seen entries: {e}"),
                            Err(e) => warn!("prune task join error: {e}"),
                        }
                    }
                }
                _ = shutdown_rx.changed() => {}
            }
        }
    }

    async fn poll_due(&self, shutdown_rx: &mut watch::Receiver<bool>) -> PollSummary {
        let now = crate::unix_now();
        let store = self.store.clone();
        let feeds = match tokio::task::spawn_blocking(move || store.due_feeds(now)).await {
            Ok(Ok(list)) if !list.is_empty() => list,
            Ok(Ok(_)) => return PollSummary::default(),
            Ok(Err(e)) => { warn!("failed to query due feeds: {e}"); return PollSummary::default(); }
            Err(e) => { warn!("due_feeds join error: {e}"); return PollSummary::default(); }
        };

        let mut pending: VecDeque<FeedRow> = feeds.into();
        let (mut active_hosts, mut fetch_set, mut push_set, mut summary) =
            (HashMap::<String, usize>::new(), JoinSet::new(), JoinSet::new(), PollSummary::default());

        while !*shutdown_rx.borrow() {
            while fetch_set.len() < MAX_FETCH_CONCURRENCY && push_set.len() < MAX_PUSH_CONCURRENCY {
                let Some(pos) = pending.iter().position(|f| active_hosts.get(&feed_host(&f.url)).copied().unwrap_or(0) < MAX_PER_HOST) else {
                    break;
                };
                let feed = pending.remove(pos).unwrap();
                let host = feed_host(&feed.url);
                *active_hosts.entry(host.clone()).or_insert(0) += 1;
                let fetcher = self.fetcher.clone();
                fetch_set.spawn(async move {
                    let out = fetcher
                        .fetch_feed(&feed.url, feed.etag.as_deref(), feed.last_modified.as_deref(), feed.body_hash.as_deref())
                        .await;
                    (feed, host, out)
                });
            }
            if fetch_set.is_empty() && push_set.is_empty() {
                break;
            }

            tokio::select! {
                Some(res) = fetch_set.join_next(), if !fetch_set.is_empty() => {
                    let Ok((feed, host, outcome)) = res else { continue; };
                    if let Some(c) = active_hosts.get_mut(&host) {
                        *c = c.saturating_sub(1);
                        if *c == 0 { active_hosts.remove(&host); }
                    }
                    summary.checked += 1;
                    match outcome {
                        Ok(FetchOutcome::NotModified { etag, last_modified, permanent_url }) => {
                            summary.not_modified += 1;
                            let next = next_fetch_ts(crate::unix_now(), self.interval_secs, feed.id);
                            if let Err(e) = self.store.record_fetch_not_modified(feed.id, permanent_url.as_deref(), etag.as_deref(), last_modified.as_deref(), next) {
                                error!(feed_id = feed.id, "failed to record 304 fetch: {e}");
                            }
                        }
                        Ok(FetchOutcome::Updated(parsed)) => {
                            let (store, telegram, cache, iv, rx) = (
                                self.store.clone(), self.telegram.clone(), Arc::clone(&self.rule_cache),
                                self.interval_secs, shutdown_rx.clone(),
                            );
                            push_set.spawn(async move { process_updated_feed(store, telegram, cache, iv, feed, parsed, rx).await });
                        }
                        Err(err) => {
                            summary.failed += 1;
                            let backoff = err.retry_after().unwrap_or_else(|| {
                                compute_backoff_secs(self.interval_secs, feed.fail_count.saturating_add(1), err.is_permanent())
                            });
                            let msg = err.to_string();
                            warn!(feed_id = feed.id, url = %feed.url, error = %msg, backoff_secs = backoff, "feed fetch failed");
                            let next = crate::unix_now().saturating_add(backoff as i64);
                            if let Err(e) = self.store.record_fetch_error(feed.id, &msg, next) {
                                error!(feed_id = feed.id, "failed to record fetch error: {e}");
                            }
                        }
                    }
                }
                Some(res) = push_set.join_next(), if !push_set.is_empty() => {
                    if let Ok(pushed) = res { summary.pushed += pushed; }
                }
                _ = shutdown_rx.changed() => {}
            }
        }
        fetch_set.abort_all();
        while let Some(res) = push_set.join_next().await {
            if let Ok(pushed) = res { summary.pushed += pushed; }
        }
        summary
    }

    async fn cleanup_idle_panels(&self, now: i64, shutdown_rx: &watch::Receiver<bool>) {
        let cutoff = now.saturating_sub(PANEL_IDLE_TTL_SECS);
        let Ok(expired) = self.store.expired_panels(cutoff) else { return; };
        for (chat_id, panel_id) in expired {
            if *shutdown_rx.borrow() { break; }
            if self.telegram.delete_messages(chat_id, &[panel_id]).await.is_ok()
                && let Err(err) = self.store.clear_panel(chat_id, Some(panel_id), Some(cutoff))
            {
                warn!(chat_id, panel_id, "failed to clear expired panel: {err}");
            }
        }
    }
}

async fn process_updated_feed(
    store: Store,
    telegram: TelegramClient,
    cache: Arc<Mutex<RuleCache>>,
    interval_secs: u64,
    feed: FeedRow,
    parsed: ParsedFeed,
    shutdown_rx: watch::Receiver<bool>,
) -> usize {
    let subs = match store.subscriptions_for_feed(feed.id) {
        Ok(list) => list,
        Err(e) => { warn!(feed_id = feed.id, "failed to load subscriptions: {e}"); return 0; }
    };

    let parsed = Arc::new(parsed);
    let now = crate::unix_now();
    let all_keys: Vec<&str> = parsed.items.iter().map(|i| i.key.as_str()).collect();
    let (mut haystacks, mut sub_tasks, mut all_delivered) = (HashMap::<usize, String>::new(), JoinSet::new(), true);

    for sub in subs {
        if *shutdown_rx.borrow() { all_delivered = false; break; }
        let compiled = match load_compiled_rules(&store, &cache, sub.id).await {
            Ok(c) if !c.is_empty() => c,
            Ok(_) => continue,
            Err(e) => { warn!(sub_id = sub.id, "failed to load rules: {e}"); all_delivered = false; continue; }
        };
        let mut seen = match store.filter_seen_and_touch(sub.id, &all_keys, now) {
            Ok(s) => s,
            Err(e) => { error!(sub_id = sub.id, "filter_seen_and_touch failed: {e}"); all_delivered = false; continue; }
        };

        let (mut matched, mut skipped) = (Vec::new(), Vec::new());
        for (idx, item) in parsed.items.iter().enumerate().rev() {
            if seen.contains(item.key.as_str()) { continue; }
            let hit = match compiled.match_all_requirement() {
                Some(req_ne) => !req_ne || !item.title.is_empty() || !item.raw_body.is_empty(),
                None => {
                    let hs = haystacks.entry(idx).or_insert_with(|| {
                        let body = item.clean_body();
                        if body.is_empty() { item.title.clone() } else { format!("{}\n{body}", item.title) }
                    });
                    compiled.matches_haystack(hs)
                }
            };
            seen.insert(item.key.clone());
            if hit { matched.push(idx); } else { skipped.push(item.key.as_str()); }
        }

        if !skipped.is_empty()
            && let Err(e) = store.upsert_seen_batch(sub.id, &skipped, now)
        {
            error!(sub_id = sub.id, "failed to mark skipped items seen: {e}");
            all_delivered = false;
        }
        if !matched.is_empty() {
            let (st, tg, pf, mut rx) = (store.clone(), telegram.clone(), Arc::clone(&parsed), shutdown_rx.clone());
            sub_tasks.spawn(async move { deliver_subscriber(&st, &tg, &pf, &sub, &matched, &mut rx).await });
        }
    }

    let mut pushed = 0usize;
    while let Some(res) = sub_tasks.join_next().await {
        match res {
            Ok((n, ok)) => { pushed += n; all_delivered &= ok; }
            Err(_) => all_delivered = false,
        }
    }

    let finish = crate::unix_now();
    let next = if *shutdown_rx.borrow() && !all_delivered { finish } else { next_fetch_ts(finish, interval_secs, feed.id) };
    if let Err(e) = store.record_fetch_success(FetchSuccessUpdate {
        feed_id: feed.id,
        title: &parsed.title,
        permanent_url: parsed.permanent_url.as_deref(),
        etag: parsed.etag.as_deref(),
        last_modified: parsed.last_modified.as_deref(),
        body_hash: Some(parsed.body_hash.as_str()),
        save_validators: all_delivered,
        next_fetch_at: next,
    }) {
        error!(feed_id = feed.id, "failed to record fetch success: {e}");
    }
    pushed
}

async fn deliver_subscriber(
    store: &Store,
    telegram: &TelegramClient,
    parsed: &ParsedFeed,
    sub: &FeedSubscriber,
    indices: &[usize],
    shutdown_rx: &mut watch::Receiver<bool>,
) -> (usize, bool) {
    let (mut sent, mut ok) = (0usize, true);
    for &idx in indices {
        if *shutdown_rx.borrow() { ok = false; break; }
        let item = &parsed.items[idx];
        let now = crate::unix_now();
        if sent == 0 {
            let cutoff = now.saturating_sub(PANEL_PUSH_YIELD_SECS);
            if let Ok(Some(pid)) = store.idle_panel_for_push(sub.chat_id, cutoff, now)
                && telegram.delete_messages(sub.chat_id, &[pid]).await.is_ok()
            {
                let _ = store.clear_panel(sub.chat_id, Some(pid), Some(cutoff));
            }
        }

        let rendered = render_push_message(sub.display_name(), item);
        let params = SendMessageParams {
            chat_id: sub.chat_id,
            text: rendered.html,
            parse_mode: "HTML",
            link_preview_options: Some(rendered.link_preview_options),
            disable_notification: (sent >= BURST_SILENT_THRESHOLD).then_some(true),
            reply_markup: None,
        };
        match telegram.send_message(&params, Some(shutdown_rx)).await {
            Ok(_) => {
                if let Err(e) = store.upsert_seen_batch(sub.id, &[item.key.as_str()], now) {
                    error!(sub_id = sub.id, "mark_seen failed after send, halting: {e}");
                    ok = false;
                    break;
                }
                sent += 1;
            }
            Err(err) if err.shutdown => { ok = false; break; }
            Err(err) if err.is_permanent_chat_error() => {
                warn!(sub_id = sub.id, chat_id = sub.chat_id, "permanent chat error: {err}");
                break;
            }
            Err(err) if err.code == 400 => {
                warn!(sub_id = sub.id, key = %item.key, "skipping 400 item: {err}");
                let _ = store.upsert_seen_batch(sub.id, &[item.key.as_str()], now);
            }
            Err(err) => {
                warn!(sub_id = sub.id, chat_id = sub.chat_id, "transient delivery error: {err}");
                ok = false;
                break;
            }
        }
    }
    (sent, ok)
}

async fn load_compiled_rules(store: &Store, cache: &Arc<Mutex<RuleCache>>, sub_id: i64) -> Result<Arc<CompiledRuleSet>, String> {
    let ver = store.rules_version();
    if let Some(hit) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(sub_id, ver) {
        return Ok(hit);
    }
    let store_bg = store.clone();
    let (compiled, ver_before) = tokio::task::spawn_blocking(move || -> Result<_, String> {
        let vb = store_bg.rules_version();
        let patterns: Vec<String> = store_bg.list_rules(sub_id)?.into_iter().map(|r| r.pattern).collect();
        let (compiled, skipped) = CompiledRuleSet::compile_lenient(&patterns);
        if skipped > 0 { warn!(sub_id, skipped, "skipped invalid stored rules"); }
        Ok((Arc::new(compiled), vb))
    })
    .await
    .map_err(|e| format!("rule compile join error: {e}"))??;

    if store.rules_version() == ver_before {
        cache.lock().unwrap_or_else(|e| e.into_inner()).insert(sub_id, ver_before, Arc::clone(&compiled));
    }
    Ok(compiled)
}

fn feed_host(url: &str) -> String {
    Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase)).unwrap_or_else(|| url.to_string())
}

fn next_fetch_ts(now: i64, base: u64, feed_id: i64) -> i64 {
    let jmax = (base / 10).min(15);
    let jitter = if jmax > 0 { (feed_id.unsigned_abs().wrapping_mul(2654435761) % (jmax + 1)) as i64 } else { 0 };
    now.saturating_add(base as i64).saturating_add(jitter)
}

fn compute_backoff_secs(base: u64, fail_count: i64, permanent: bool) -> u64 {
    if permanent {
        return base.saturating_mul(16).clamp(1800, 86_400).max(base);
    }
    let shift = (fail_count.max(1) - 1).min(5) as u32;
    base.saturating_mul(1u64 << shift).clamp(60, base.max(3600))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_respects_large_base_interval_and_permanent_errors() {
        assert_eq!(compute_backoff_secs(180, 1, false), 180);
        assert_eq!(compute_backoff_secs(180, 10, false), 3600);
        assert_eq!(compute_backoff_secs(86_400, 1, false), 86_400);
        assert_eq!(compute_backoff_secs(180, 1, true), 2880);
    }

    #[test]
    fn rule_cache_invalidates_on_version_change() {
        let mut cache = RuleCache::default();
        let set = Arc::new(CompiledRuleSet::match_all(false));
        cache.insert(1, 1, Arc::clone(&set));
        assert!(cache.get(1, 1).is_some() && cache.get(1, 2).is_none());
    }
}

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tracing::{info, warn};

use crate::feed::{DiscoveryOutcome, FetchError, FetchOutcome, Fetcher, ParsedFeed, validate_http_url};
use crate::feed::matcher::parse_rules_input;
use crate::telegram::render::{
    RULE_PAGE_SIZE, render_add_feed_view, render_add_rules_view, render_delete_confirm_view,
    render_home_view, render_loading_view, render_pick_feed_view, render_sub_view,
};
use crate::store::{
    AddRulesError, AddSubscriptionError, MAX_RULES_PER_SUBSCRIPTION, MAX_SUBSCRIPTIONS_PER_USER,
    PanelState, Store, UpsertSub,
};
use crate::telegram::{
    CallbackQuery, InlineKeyboardMarkup, LinkPreviewOptions, Message, SendMessageParams,
    TelegramClient,
};

const PENDING_TTL_SECS: i64 = 300;
const OFFSET_META_KEY: &str = "update_offset";

#[derive(Clone)]
pub struct BotApp {
    allowed_user_ids: Arc<HashSet<i64>>,
    interval_secs: u64,
    bot_username: Option<Arc<str>>,
    store: Store,
    fetcher: Fetcher,
    telegram: TelegramClient,
    in_flight: Arc<Mutex<HashSet<i64>>>,
}

impl BotApp {
    pub fn new(
        allowed_user_ids: HashSet<i64>,
        interval_secs: u64,
        bot_username: Option<String>,
        store: Store,
        fetcher: Fetcher,
        telegram: TelegramClient,
    ) -> Self {
        Self {
            allowed_user_ids: Arc::new(allowed_user_ids),
            interval_secs,
            bot_username: bot_username.map(|u| Arc::from(u.to_ascii_lowercase())),
            store,
            fetcher,
            telegram,
            in_flight: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub async fn run_polling(self, mut shutdown_rx: watch::Receiver<bool>) {
        let mut offset = self
            .store
            .get_meta_i64(OFFSET_META_KEY)
            .unwrap_or_else(|e| { warn!("failed to load update_offset: {e}"); None })
            .unwrap_or(0);
        let mut backoff = 1u64;

        while !*shutdown_rx.borrow() {
            let updates = tokio::select! {
                res = self.telegram.get_updates(offset, 30) => res,
                _ = shutdown_rx.changed() => break,
            };
            match updates {
                Ok(list) => {
                    backoff = 1;
                    for upd in list {
                        if *shutdown_rx.borrow() { break; }
                        offset = offset.max(upd.update_id + 1);
                        if let Err(e) = self.store.set_meta_i64(OFFSET_META_KEY, offset) {
                            warn!("failed to persist update_offset: {e}");
                        }
                        if let Some(msg) = upd.message { self.handle_message(msg, &shutdown_rx).await; }
                        else if let Some(cb) = upd.callback_query { self.handle_callback(cb, &shutdown_rx).await; }
                    }
                }
                Err(err) => {
                    warn!("getUpdates failed: {err}; retrying in {backoff}s");
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(backoff)) => {}
                        _ = shutdown_rx.changed() => break,
                    }
                    backoff = (backoff * 2).min(30);
                }
            }
        }
    }

    fn is_authorized_private(&self, user_id: i64, chat_id: i64, chat_type: Option<&str>) -> bool {
        self.allowed_user_ids.contains(&user_id)
            && chat_id == user_id
            && chat_type.is_none_or(|t| t == "private")
    }

    async fn handle_message(&self, msg: Message, shutdown_rx: &watch::Receiver<bool>) {
        let Some(from) = msg.from.as_ref() else { return; };
        if !self.is_authorized_private(from.id, msg.chat.id, msg.chat.kind.as_deref()) { return; }
        let Some(text) = msg.text.as_deref().map(str::trim).filter(|s| !s.is_empty()) else { return; };

        let chat_id = msg.chat.id;
        match extract_command(text, self.bot_username.as_deref()) {
            Some("/start") => return self.open_fresh_home(chat_id, Some(msg.message_id)).await,
            Some("/cancel") => return self.handle_text_cancel(chat_id, msg.message_id).await,
            _ => {}
        }

        let now = crate::unix_now();
        let sess = self.store.get_session(chat_id).unwrap_or_else(|e| { warn!(chat_id, "get_session failed: {e}"); None });
        if let Some(ref s) = sess
            && let Some(PanelState::AddRules { sub_id, page }) = s.state
        {
            if s.expires_at >= now {
                return self.apply_rules_input(chat_id, sub_id, msg.message_id, page, true, text).await;
            }
            if let Some(pid) = s.panel_message_id {
                let _ = self.store.save_panel(chat_id, pid, true, &PanelState::Home { page: 0 }, 0, now);
            }
        }

        if text == "取消" {
            return self.handle_text_cancel(chat_id, msg.message_id).await;
        }
        if let Some(url) = extract_url(text) {
            return self.start_subscribe_url(chat_id, Some(msg.message_id), url, shutdown_rx.clone()).await;
        }

        match sess.and_then(|s| s.state.map(|st| (st, s.expires_at))) {
            Some((PanelState::AddFeed, exp)) if exp >= now => {
                let _ = self.telegram.delete_messages(chat_id, &[msg.message_id]).await;
                let (body, kb) = render_add_feed_view(Some("未识别到 http(s) 链接"));
                let _ = self.render_panel(chat_id, None, PanelState::AddFeed, now + PENDING_TTL_SECS, body, kb).await;
            }
            Some((PanelState::SubDetail { sub_id, page }, _)) => {
                self.apply_rules_input(chat_id, sub_id, msg.message_id, page, false, text).await;
            }
            _ => {}
        }
    }

    async fn handle_text_cancel(&self, chat_id: i64, user_msg_id: i64) {
        let _ = self.telegram.delete_messages(chat_id, &[user_msg_id]).await;
        let Ok(Some(sess)) = self.store.get_session(chat_id) else { return; };
        let Some(pid) = sess.panel_message_id else { return; };
        match sess.state {
            Some(PanelState::AddRules { sub_id, page }) | Some(PanelState::DeleteConfirm { sub_id, page }) => {
                self.show_sub(chat_id, Some(pid), sub_id, page, None).await;
            }
            Some(PanelState::AddFeed) | Some(PanelState::PickFeed { .. }) => {
                self.show_home(chat_id, Some(pid), 0, None).await;
            }
            _ => {
                if self.telegram.delete_messages(chat_id, &[pid]).await.is_ok() {
                    let _ = self.store.clear_panel(chat_id, Some(pid), None);
                }
            }
        }
    }

    async fn handle_callback(&self, cb: CallbackQuery, shutdown_rx: &watch::Receiver<bool>) {
        let Some(msg) = cb.message.as_ref() else {
            return self.telegram.answer_callback_query(&cb.id, None).await;
        };
        if !self.is_authorized_private(cb.from.id, msg.chat.id, msg.chat.kind.as_deref()) { return; }
        let Some(data) = cb.data.as_deref() else {
            return self.telegram.answer_callback_query(&cb.id, None).await;
        };

        let (chat_id, pid, now) = (msg.chat.id, msg.message_id, crate::unix_now());
        let active_pid = self.store.get_session(chat_id).ok().flatten().and_then(|s| s.panel_message_id);
        if active_pid != Some(pid) {
            return self.telegram.answer_callback_query(&cb.id, Some("面板已过期，请发 /start")).await;
        }

        let mut p = data.split(':');
        let act = p.next().unwrap_or("");
        let a = p.next();
        let b = p.next();
        let c = p.next();
        let d = p.next();

        match act {
            "close" => {
                let ids = [pid];
                let (del, _) = tokio::join!(
                    self.telegram.delete_messages(chat_id, &ids),
                    self.telegram.answer_callback_query(&cb.id, None),
                );
                if del.is_ok() { let _ = self.store.clear_panel(chat_id, Some(pid), None); }
            }
            "h" => {
                let page = a.and_then(|s| s.parse().ok()).unwrap_or(0);
                tokio::join!(
                    self.show_home(chat_id, Some(pid), page, None),
                    self.telegram.answer_callback_query(&cb.id, None),
                );
            }
            "s" => match a.and_then(|s| s.parse::<i64>().ok()) {
                Some(sub_id) => {
                    let page = b.and_then(|s| s.parse().ok()).unwrap_or(0);
                    tokio::join!(
                        self.show_sub(chat_id, Some(pid), sub_id, page, None),
                        self.telegram.answer_callback_query(&cb.id, None),
                    );
                }
                None => self.telegram.answer_callback_query(&cb.id, None).await,
            },
            "af" => match self.store.count_subscriptions(chat_id) {
                Ok(n) if n >= MAX_SUBSCRIPTIONS_PER_USER => {
                    let m = format!("订阅已达上限（{MAX_SUBSCRIPTIONS_PER_USER} 个），请先删除旧订阅");
                    self.telegram.answer_callback_query(&cb.id, Some(&m)).await;
                }
                Err(e) => {
                    warn!(chat_id, "count_subscriptions failed: {e}");
                    self.telegram.answer_callback_query(&cb.id, Some("读取订阅失败，请稍后重试")).await;
                }
                Ok(_) => {
                    let (body, kb) = render_add_feed_view(None);
                    tokio::join!(
                        self.render_panel(chat_id, Some(pid), PanelState::AddFeed, now + PENDING_TTL_SECS, body, kb),
                        self.telegram.answer_callback_query(&cb.id, None),
                    );
                }
            },
            "pf" => self.handle_pick_candidate(chat_id, pid, a.unwrap_or(""), &cb.id, now, shutdown_rx.clone()).await,
            "ar" => {
                let Some(sub_id) = a.and_then(|s| s.parse::<i64>().ok()) else {
                    return self.telegram.answer_callback_query(&cb.id, None).await;
                };
                let page = b.and_then(|s| s.parse().ok()).unwrap_or(0);
                match self.store.get_subscription(chat_id, sub_id) {
                    Ok(Some(sub)) if sub.rule_count as usize >= MAX_RULES_PER_SUBSCRIPTION => {
                        let m = format!("规则已达上限（{MAX_RULES_PER_SUBSCRIPTION} 条），请先删除旧规则");
                        self.telegram.answer_callback_query(&cb.id, Some(&m)).await;
                    }
                    Ok(Some(sub)) => {
                        let (body, kb) = render_add_rules_view(sub.display_name(), sub_id, page, None);
                        tokio::join!(
                            self.render_panel(chat_id, Some(pid), PanelState::AddRules { sub_id, page }, now + PENDING_TTL_SECS, body, kb),
                            self.telegram.answer_callback_query(&cb.id, None),
                        );
                    }
                    Ok(None) => {
                        tokio::join!(
                            self.show_home(chat_id, Some(pid), 0, None),
                            self.telegram.answer_callback_query(&cb.id, Some("订阅不存在")),
                        );
                    }
                    Err(e) => {
                        warn!(chat_id, sub_id, "get_subscription failed: {e}");
                        self.telegram.answer_callback_query(&cb.id, Some("读取订阅失败，请重试")).await;
                    }
                }
            }
            "rm" => match (a.and_then(|s| s.parse::<i64>().ok()), b.and_then(|s| s.parse::<i64>().ok())) {
                (Some(sub_id), Some(rule_id)) => {
                    let page = c.and_then(|s| s.parse().ok()).unwrap_or(0);
                    let num = d.unwrap_or("");
                    match self.store.delete_rule(chat_id, sub_id, rule_id) {
                        Ok(deleted) => {
                            let toast = if deleted { format!("已删除规则 #{num}") } else { "规则不存在".to_string() };
                            tokio::join!(
                                self.show_sub(chat_id, Some(pid), sub_id, page, None),
                                self.telegram.answer_callback_query(&cb.id, Some(&toast)),
                            );
                        }
                        Err(e) => {
                            warn!(chat_id, sub_id, rule_id, "delete_rule failed: {e}");
                            self.telegram.answer_callback_query(&cb.id, Some("删除失败，请重试")).await;
                        }
                    }
                }
                _ => self.telegram.answer_callback_query(&cb.id, None).await,
            },
            "ds" => {
                let Some(sub_id) = a.and_then(|s| s.parse::<i64>().ok()) else {
                    return self.telegram.answer_callback_query(&cb.id, None).await;
                };
                let page = b.and_then(|s| s.parse().ok()).unwrap_or(0);
                match self.store.get_subscription(chat_id, sub_id) {
                    Ok(Some(sub)) => {
                        let (body, kb) = render_delete_confirm_view(&sub, page);
                        tokio::join!(
                            self.render_panel(chat_id, Some(pid), PanelState::DeleteConfirm { sub_id, page }, 0, body, kb),
                            self.telegram.answer_callback_query(&cb.id, None),
                        );
                    }
                    Ok(None) => {
                        tokio::join!(
                            self.show_home(chat_id, Some(pid), 0, None),
                            self.telegram.answer_callback_query(&cb.id, Some("订阅不存在")),
                        );
                    }
                    Err(e) => {
                        warn!(chat_id, sub_id, "get_subscription failed: {e}");
                        self.telegram.answer_callback_query(&cb.id, Some("读取订阅失败，请重试")).await;
                    }
                }
            }
            "cds" => match a.and_then(|s| s.parse::<i64>().ok()) {
                Some(sub_id) => match self.store.delete_subscription(chat_id, sub_id) {
                    Ok(deleted) => {
                        let toast = if deleted { "已删除订阅" } else { "订阅已不存在" };
                        tokio::join!(
                            self.show_home(chat_id, Some(pid), 0, None),
                            self.telegram.answer_callback_query(&cb.id, Some(toast)),
                        );
                    }
                    Err(e) => {
                        warn!(chat_id, sub_id, "delete_subscription failed: {e}");
                        self.telegram.answer_callback_query(&cb.id, Some("删除失败，请重试")).await;
                    }
                },
                None => self.telegram.answer_callback_query(&cb.id, None).await,
            },
            _ => self.telegram.answer_callback_query(&cb.id, None).await,
        }
    }

    async fn open_fresh_home(&self, chat_id: i64, user_msg_id: Option<i64>) {
        let mut del = Vec::with_capacity(2);
        if let Some(uid) = user_msg_id { del.push(uid); }
        if let Ok(Some(s)) = self.store.get_session(chat_id)
            && let Some(old_id) = s.panel_message_id
        {
            del.push(old_id);
        }
        if !del.is_empty() { let _ = self.telegram.delete_messages(chat_id, &del).await; }

        let (text, kb) = self.build_home_view(chat_id, 0, None);
        if let Some(sent_id) = self.send_panel(chat_id, text, kb).await
            && let Err(e) = self.store.save_panel(chat_id, sent_id, false, &PanelState::Home { page: 0 }, 0, crate::unix_now())
        {
            warn!(chat_id, "save_panel failed: {e}");
        }
    }

    async fn show_home(&self, chat_id: i64, panel_id: Option<i64>, page: usize, notice: Option<&str>) {
        let (text, kb) = self.build_home_view(chat_id, page, notice);
        self.render_panel(chat_id, panel_id, PanelState::Home { page }, 0, text, kb).await;
    }

    async fn show_sub(&self, chat_id: i64, panel_id: Option<i64>, sub_id: i64, page: usize, notice: Option<&str>) {
        let sub = match self.store.get_subscription(chat_id, sub_id) {
            Ok(Some(s)) => s,
            Ok(None) => return self.show_home(chat_id, panel_id, 0, Some("⚠ 订阅不存在")).await,
            Err(e) => {
                warn!(chat_id, sub_id, "get_subscription failed: {e}");
                return self.show_home(chat_id, panel_id, 0, Some("⚠ 数据库读取失败")).await;
            }
        };
        let (rules, err_notice) = match self.store.list_rules(sub_id) {
            Ok(r) => (r, None),
            Err(e) => { warn!(sub_id, "list_rules failed: {e}"); (Vec::new(), Some(format!("⚠ 规则读取失败：{e}"))) }
        };
        let total_pages = rules.len().div_ceil(RULE_PAGE_SIZE).max(1);
        let cur = page.min(total_pages - 1);
        let (text, kb) = render_sub_view(&sub, &rules, cur, err_notice.as_deref().or(notice));
        self.render_panel(chat_id, panel_id, PanelState::SubDetail { sub_id, page: cur }, 0, text, kb).await;
    }

    async fn render_panel(
        &self,
        chat_id: i64,
        known_pid: Option<i64>,
        state: PanelState,
        expires_at: i64,
        text: String,
        kb: InlineKeyboardMarkup,
    ) -> Option<i64> {
        let now = crate::unix_now();
        let target_pid = known_pid.or_else(|| self.store.get_session(chat_id).ok().flatten()?.panel_message_id);
        if let Some(pid) = target_pid {
            match self.telegram.edit_message_text(chat_id, pid, &text, Some(&kb)).await {
                Ok(()) => {
                    let _ = self.store.save_panel(chat_id, pid, true, &state, expires_at, now);
                    return Some(pid);
                }
                Err(err) => {
                    warn!(chat_id, pid, "edit_message_text failed: {err}");
                    if known_pid.is_some() && !err.is_message_gone() {
                        return Some(pid);
                    }
                }
            }
        }
        if let Some(sent_id) = self.send_panel(chat_id, text, kb).await {
            if let Err(e) = self.store.save_panel(chat_id, sent_id, false, &state, expires_at, now) {
                warn!(chat_id, sent_id, "save_panel failed: {e}");
            }
            return Some(sent_id);
        }
        None
    }

    fn panel_still_active(&self, chat_id: i64, expected_pid: Option<i64>) -> bool {
        match expected_pid {
            Some(pid) => self.store.get_session(chat_id).ok().flatten().and_then(|s| s.panel_message_id) == Some(pid),
            None => true,
        }
    }

    async fn send_panel(&self, chat_id: i64, text: String, kb: InlineKeyboardMarkup) -> Option<i64> {
        let params = SendMessageParams {
            chat_id,
            text,
            parse_mode: "HTML",
            link_preview_options: Some(LinkPreviewOptions::disabled()),
            disable_notification: None,
            reply_markup: Some(kb),
        };
        self.telegram
            .send_message(&params, None)
            .await
            .map_err(|e| warn!(chat_id, "send_message panel failed: {e}"))
            .ok()
            .map(|m| m.message_id)
    }

    fn build_home_view(&self, chat_id: i64, page: usize, notice: Option<&str>) -> (String, InlineKeyboardMarkup) {
        match self.store.list_subscriptions(chat_id) {
            Ok(subs) => render_home_view(&subs, page, notice),
            Err(e) => {
                warn!(chat_id, "list_subscriptions failed: {e}");
                render_home_view(&[], 0, Some(&format!("⚠ 数据库读取失败：{e}")))
            }
        }
    }

    async fn apply_rules_input(&self, chat_id: i64, sub_id: i64, msg_id: i64, page: usize, from_add_rules: bool, text: &str) {
        let ids = [msg_id];
        let del_fut = self.telegram.delete_messages(chat_id, &ids);
        let parsed_res = parse_rules_input(text, MAX_RULES_PER_SUBSCRIPTION);
        let _ = del_fut.await;

        let parsed = match parsed_res {
            Ok(p) => p,
            Err(err) => return self.show_rules_error(chat_id, sub_id, page, from_add_rules, &format!("⚠ {err}")).await,
        };

        match self.store.add_rules(chat_id, sub_id, &parsed, crate::unix_now()) {
            Ok(added) => {
                let notice = if added == 0 {
                    "规则已存在，无需重复添加".to_string()
                } else if added == parsed.len() {
                    format!("✓ 新增 {added} 条规则")
                } else {
                    format!("✓ 新增 {added} 条 · 跳过 {} 重复", parsed.len() - added)
                };
                self.show_sub(chat_id, None, sub_id, usize::MAX, Some(&notice)).await;
            }
            Err(AddRulesError::LimitExceeded { existing, incoming_new, max }) => {
                let rem = max.saturating_sub(existing);
                let msg = if rem == 0 {
                    format!("⚠ 规则已达上限（{max} 条），请先删除旧规则")
                } else {
                    format!("⚠ 超出规则上限（{max} 条），当前已有 {existing} 条（剩余 {rem} 个名额），本次需新增 {incoming_new} 条，未写入")
                };
                self.show_rules_error(chat_id, sub_id, page, from_add_rules, &msg).await;
            }
            Err(AddRulesError::NotFound) => self.show_home(chat_id, None, 0, Some("⚠ 订阅不存在")).await,
            Err(AddRulesError::Storage(e)) => {
                warn!(chat_id, sub_id, "add_rules failed: {e}");
                self.show_home(chat_id, None, 0, Some(&format!("⚠ 保存失败：{e}"))).await;
            }
        }
    }

    async fn show_rules_error(&self, chat_id: i64, sub_id: i64, page: usize, from_add_rules: bool, err_msg: &str) {
        let Ok(Some(sub)) = self.store.get_subscription(chat_id, sub_id) else {
            return self.show_home(chat_id, None, 0, Some("⚠ 订阅不存在")).await;
        };
        if from_add_rules {
            let (body, kb) = render_add_rules_view(sub.display_name(), sub_id, page, Some(err_msg));
            let _ = self.render_panel(chat_id, None, PanelState::AddRules { sub_id, page }, crate::unix_now() + PENDING_TTL_SECS, body, kb).await;
        } else {
            self.show_sub(chat_id, None, sub_id, page, Some(err_msg)).await;
        }
    }

    async fn start_subscribe_url(
        &self,
        chat_id: i64,
        user_msg_id: Option<i64>,
        raw_url: String,
        shutdown_rx: watch::Receiver<bool>,
    ) {
        if let Some(uid) = user_msg_id { let _ = self.telegram.delete_messages(chat_id, &[uid]).await; }
        let url = match validate_http_url(&raw_url) {
            Ok(u) => u,
            Err(e) => return self.show_home(chat_id, None, 0, Some(&format!("⚠ {e}"))).await,
        };
        if let Ok(Some(sub_id)) = self.store.find_subscription_by_url(chat_id, &url) {
            return self.show_sub(chat_id, None, sub_id, 0, Some("已订阅该源")).await;
        }
        match self.store.count_subscriptions(chat_id) {
            Ok(n) if n >= MAX_SUBSCRIPTIONS_PER_USER => {
                let m = format!("⚠ 订阅已达上限（{MAX_SUBSCRIPTIONS_PER_USER} 个），请先删除旧订阅");
                return self.show_home(chat_id, None, 0, Some(&m)).await;
            }
            Err(e) => {
                warn!(chat_id, "count_subscriptions failed: {e}");
                return self.show_home(chat_id, None, 0, Some("⚠ 数据库读取失败，请稍后重试")).await;
            }
            Ok(_) => {}
        }
        self.spawn_fetch(chat_id, None, url, None, shutdown_rx).await;
    }

    async fn handle_pick_candidate(
        &self,
        chat_id: i64,
        pid: i64,
        idx_str: &str,
        cb_id: &str,
        now: i64,
        shutdown_rx: watch::Receiver<bool>,
    ) {
        let idx = idx_str.parse::<usize>().ok();
        let target = self
            .store
            .get_session(chat_id)
            .ok()
            .flatten()
            .filter(|s| s.panel_message_id == Some(pid) && s.expires_at >= now)
            .and_then(|s| match s.state {
                Some(PanelState::PickFeed { candidates, origin_is_private }) => {
                    idx.and_then(|i| candidates.get(i).map(|c| (c.url.clone(), origin_is_private)))
                }
                _ => None,
            });
        let Some((url, origin_is_private)) = target else {
            tokio::join!(
                self.telegram.answer_callback_query(cb_id, Some("已过期，请重新发送链接")),
                self.show_home(chat_id, Some(pid), 0, None),
            );
            return;
        };
        self.telegram.answer_callback_query(cb_id, Some("正在订阅...")).await;
        self.spawn_fetch(chat_id, Some(pid), url, Some(origin_is_private), shutdown_rx).await;
    }

    async fn spawn_fetch(
        &self,
        chat_id: i64,
        pid: Option<i64>,
        url: String,
        candidate_policy: Option<bool>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        if !self.in_flight.lock().unwrap_or_else(|e| e.into_inner()).insert(chat_id) {
            return;
        }
        let (loading, kb) = render_loading_view(&url);
        let loading_pid = self.render_panel(chat_id, pid, PanelState::Home { page: 0 }, 0, loading, kb).await;

        let app = self.clone();
        tokio::spawn(async move {
            let fetch_fut = async {
                match candidate_policy {
                    None => app.fetcher.discover_or_fetch(&url).await,
                    Some(allow_private) => app
                        .fetcher
                        .fetch_feed_with_policy(&url, None, None, None, Some(allow_private))
                        .await
                        .and_then(|o| match o {
                            FetchOutcome::Updated(f) => Ok(DiscoveryOutcome::Feed(f)),
                            FetchOutcome::NotModified { .. } => Err(FetchError::Transient("源未返回内容".into())),
                        }),
                }
            };
            let result = tokio::select! {
                res = fetch_fut => Some(res),
                _ = shutdown_rx.changed() => None,
            };
            app.in_flight.lock().unwrap_or_else(|e| e.into_inner()).remove(&chat_id);
            let Some(result) = result else { return; };

            match result {
                Ok(DiscoveryOutcome::Feed(feed)) => app.save_and_open_feed(chat_id, loading_pid, feed).await,
                Ok(DiscoveryOutcome::Candidates { candidates, origin_is_private }) => {
                    if app.panel_still_active(chat_id, loading_pid) {
                        let (text, kb) = render_pick_feed_view(&candidates);
                        let _ = app.render_panel(
                            chat_id,
                            loading_pid,
                            PanelState::PickFeed { candidates, origin_is_private },
                            crate::unix_now() + PENDING_TTL_SECS,
                            text,
                            kb,
                        )
                        .await;
                    }
                }
                Err(err) => {
                    if app.panel_still_active(chat_id, loading_pid) {
                        app.show_home(chat_id, loading_pid, 0, Some(&format!("⚠ {err}"))).await;
                    }
                }
            }
        });
    }

    async fn save_and_open_feed(&self, chat_id: i64, loading_pid: Option<i64>, feed: ParsedFeed) {
        let now = crate::unix_now();
        let keys: Vec<&str> = feed.items.iter().map(|i| i.key.as_str()).collect();
        match self.store.upsert_subscription(UpsertSub {
            chat_id,
            url: &feed.final_url,
            title: &feed.title,
            etag: feed.etag.as_deref(),
            last_modified: feed.last_modified.as_deref(),
            body_hash: Some(feed.body_hash.as_str()),
            seed_keys: &keys,
            now,
            next_fetch_at: now.saturating_add(self.interval_secs as i64),
        }) {
            Ok((sub_id, created)) => {
                let notice = if created {
                    info!(chat_id, sub_id, url = %feed.final_url, seeded = keys.len(), "subscription added");
                    format!("✓ 已订阅 · 跳过 {} 条历史", keys.len())
                } else {
                    "已订阅该源".to_string()
                };
                if self.panel_still_active(chat_id, loading_pid) {
                    self.show_sub(chat_id, loading_pid, sub_id, 0, Some(&notice)).await;
                }
            }
            Err(AddSubscriptionError::LimitReached { max }) => {
                if self.panel_still_active(chat_id, loading_pid) {
                    let m = format!("⚠ 订阅已达上限（{max} 个），请先删除旧订阅");
                    self.show_home(chat_id, loading_pid, 0, Some(&m)).await;
                }
            }
            Err(AddSubscriptionError::Storage(e)) => {
                warn!(chat_id, "upsert_subscription failed: {e}");
                if self.panel_still_active(chat_id, loading_pid) {
                    self.show_home(chat_id, loading_pid, 0, Some(&format!("⚠ 保存失败：{e}"))).await;
                }
            }
        }
    }
}

fn extract_command<'a>(text: &'a str, bot_username: Option<&str>) -> Option<&'a str> {
    let first = text.split_whitespace().next()?;
    if !first.starts_with('/') { return None; }
    match first.split_once('@') {
        Some((cmd, target)) => bot_username.is_none_or(|me| target.eq_ignore_ascii_case(me)).then_some(cmd),
        None => Some(first),
    }
}

fn extract_url(text: &str) -> Option<String> {
    text.split_whitespace()
        .map(|t| t.trim_matches(|c: char| matches!(c, '<' | '>' | '"' | '\'' | '(' | ')')))
        .find(|t| t.starts_with("http://") || t.starts_with("https://"))
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_commands_respecting_bot_username_and_urls() {
        assert_eq!(extract_command("/start", Some("rssift_bot")), Some("/start"));
        assert_eq!(extract_command("/start@RSSift_Bot", Some("rssift_bot")), Some("/start"));
        assert_eq!(extract_command("/start@other_bot", Some("rssift_bot")), None);
        assert_eq!(extract_url("看看 <https://blog.rust-lang.org/feed.xml>").as_deref(), Some("https://blog.rust-lang.org/feed.xml"));
        assert_eq!(extract_url("ftp://example.com/file"), None);
    }

    #[test]
    fn enforces_private_chat_authorization() {
        let app = BotApp::new(
            HashSet::from([42]),
            180,
            Some("rssift_bot".into()),
            Store::open_in_memory().unwrap(),
            Fetcher::new().unwrap(),
            TelegramClient::new("https://api.telegram.org", "tok").unwrap(),
        );
        assert!(app.is_authorized_private(42, 42, Some("private")));
        assert!(!app.is_authorized_private(42, -100123456, Some("supergroup")));
        assert!(!app.is_authorized_private(42, 99, Some("private")));
        assert!(!app.is_authorized_private(99, 99, Some("private")));
    }

    #[tokio::test]
    async fn state_machine_prevents_delete_confirm_leak_and_prioritizes_add_rules() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let body = r#"{"ok":true,"result":{"message_id":999,"chat":{"id":42,"type":"private"}}}"#;
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let store = Store::open_in_memory().unwrap();
        let (sub_id, _) = store
            .upsert_subscription(UpsertSub {
                chat_id: 42,
                url: "https://example.com/rss",
                title: "Ex",
                etag: None,
                last_modified: None,
                body_hash: None,
                seed_keys: &[],
                now: 10,
                next_fetch_at: 190,
            })
            .unwrap();
        let app = BotApp::new(
            HashSet::from([42]),
            180,
            Some("rssift_bot".into()),
            store.clone(),
            Fetcher::new().unwrap(),
            TelegramClient::new(&format!("http://{addr}"), "tok").unwrap(),
        );
        let mk_msg = |id, text: &str| Message {
            message_id: id,
            from: Some(crate::telegram::User { id: 42 }),
            chat: crate::telegram::Chat { id: 42, kind: Some("private".into()) },
            text: Some(text.into()),
        };

        let (_tx, rx) = watch::channel(false);
        let now = crate::unix_now();
        store.save_panel(42, 100, false, &PanelState::DeleteConfirm { sub_id, page: 0 }, 0, now).unwrap();
        app.handle_message(mk_msg(1, "确认"), &rx).await;
        assert!(store.list_rules(sub_id).unwrap().is_empty());

        store.save_panel(42, 100, false, &PanelState::AddRules { sub_id, page: 0 }, now + 300, now).unwrap();
        app.handle_message(mk_msg(2, "+https://github.com/rust-lang\n取消"), &rx).await;
        let rules: Vec<String> = store.list_rules(sub_id).unwrap().into_iter().map(|r| r.pattern).collect();
        assert_eq!(rules, vec!["+https://github.com/rust-lang", "取消"]);

        store.save_panel(42, 100, false, &PanelState::AddRules { sub_id, page: 0 }, now - 10, now - 310).unwrap();
        app.handle_message(mk_msg(3, "stale-text-should-not-save"), &rx).await;
        assert_eq!(store.list_rules(sub_id).unwrap().len(), 2);

        store.save_panel(42, 100, false, &PanelState::SubDetail { sub_id, page: 0 }, 0, now).unwrap();
        app.handle_message(mk_msg(4, "[unclosed"), &rx).await;
        assert_eq!(
            store.get_session(42).unwrap().unwrap().state,
            Some(PanelState::SubDetail { sub_id, page: 0 })
        );
        srv.abort();
    }
}

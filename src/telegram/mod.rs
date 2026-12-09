pub mod bot;
pub mod render;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::Client;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tracing::warn;

const CHAT_PACE: Duration = Duration::from_millis(1050);
const GLOBAL_PACE: Duration = Duration::from_millis(35);
const SHORT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_TG_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_RETRY_AFTER_SECS: u64 = 300;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ButtonStyle {
    Primary,
    Danger,
}

#[derive(Debug, Serialize)]
pub struct InlineKeyboardButton {
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callback_data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub style: Option<ButtonStyle>,
}

impl InlineKeyboardButton {
    pub fn callback(text: impl Into<String>, data: impl Into<String>) -> Self {
        Self { text: text.into(), callback_data: Some(data.into()), style: None }
    }

    pub fn callback_styled(text: impl Into<String>, data: impl Into<String>, style: ButtonStyle) -> Self {
        Self { text: text.into(), callback_data: Some(data.into()), style: Some(style) }
    }
}

#[derive(Debug, Serialize)]
pub struct InlineKeyboardMarkup {
    pub inline_keyboard: Vec<Vec<InlineKeyboardButton>>,
}

#[derive(Debug, Serialize)]
pub struct LinkPreviewOptions {
    pub is_disabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefer_small_media: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub show_above_text: Option<bool>,
}

impl LinkPreviewOptions {
    pub fn disabled() -> Self {
        Self { is_disabled: true, url: None, prefer_small_media: None, show_above_text: None }
    }

    pub fn small(url: &str) -> Self {
        Self {
            is_disabled: false,
            url: Some(url.to_string()),
            prefer_small_media: Some(true),
            show_above_text: Some(false),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SendMessageParams {
    pub chat_id: i64,
    pub text: String,
    pub parse_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_preview_options: Option<LinkPreviewOptions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_notification: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_markup: Option<InlineKeyboardMarkup>,
}

#[derive(Debug, Deserialize)]
pub struct BotUser {
    pub id: i64,
    pub username: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Update {
    pub update_id: i64,
    pub message: Option<Message>,
    pub callback_query: Option<CallbackQuery>,
}

#[derive(Debug, Deserialize)]
pub struct Message {
    pub message_id: i64,
    pub from: Option<User>,
    pub chat: Chat,
    pub text: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct User {
    pub id: i64,
}

#[derive(Debug, Deserialize)]
pub struct Chat {
    pub id: i64,
    #[serde(rename = "type")]
    pub kind: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub id: String,
    pub from: User,
    pub message: Option<Message>,
    pub data: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApiResponse<T> {
    ok: bool,
    result: Option<T>,
    description: Option<String>,
    error_code: Option<u16>,
    parameters: Option<ResponseParameters>,
}

#[derive(Debug, Deserialize)]
struct ResponseParameters {
    retry_after: Option<u64>,
}

#[derive(Debug)]
pub struct ApiError {
    pub code: u16,
    pub description: String,
    retry_after: Option<u64>,
    pub shutdown: bool,
}

impl ApiError {
    fn new(code: u16, description: impl Into<String>) -> Self {
        Self { code, description: description.into(), retry_after: None, shutdown: false }
    }

    fn shutdown_err() -> Self {
        Self { code: 0, description: "cancelled by shutdown".into(), retry_after: None, shutdown: true }
    }

    pub fn is_permanent_chat_error(&self) -> bool {
        self.code == 403
            || (self.code == 400 && {
                let d = self.description.to_ascii_lowercase();
                d.contains("chat not found") || d.contains("user is deactivated") || d.contains("bot was blocked")
            })
    }

    pub fn is_message_gone(&self) -> bool {
        self.code == 400 && {
            let d = self.description.to_ascii_lowercase();
            d.contains("message to delete not found")
                || d.contains("message to edit not found")
                || d.contains("message can't be deleted")
                || d.contains("message can't be edited")
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Telegram API {}: {}", self.code, self.description)
    }
}

#[derive(Default)]
struct RateState {
    last_global: Option<Instant>,
    global_blocked_until: Option<Instant>,
    per_chat: HashMap<i64, Instant>,
    chat_blocked_until: HashMap<i64, Instant>,
}

impl RateState {
    fn reserve_slot(&mut self, chat_id: Option<i64>, now: Instant) -> Instant {
        let mut global_slot = now;
        if let Some(g) = self.last_global { global_slot = global_slot.max(g + GLOBAL_PACE); }
        if let Some(u) = self.global_blocked_until { global_slot = global_slot.max(u); }
        self.last_global = Some(global_slot);

        let Some(cid) = chat_id else {
            return global_slot;
        };
        let mut slot = global_slot;
        if let Some(&c) = self.per_chat.get(&cid) { slot = slot.max(c + CHAT_PACE); }
        if let Some(&u) = self.chat_blocked_until.get(&cid) { slot = slot.max(u); }
        self.per_chat.insert(cid, slot);
        if self.per_chat.len() > 256 {
            let stale = now.checked_sub(Duration::from_secs(600)).unwrap_or(now);
            self.per_chat.retain(|_, v| *v > stale);
            self.chat_blocked_until.retain(|_, v| *v > now);
        }
        slot
    }

    fn note_rate_limit(&mut self, chat_id: Option<i64>, retry_after_secs: u64, now: Instant) {
        let until = now + Duration::from_secs(retry_after_secs.clamp(1, MAX_RETRY_AFTER_SECS) + 1);
        match chat_id {
            Some(cid) => {
                let entry = self.chat_blocked_until.entry(cid).or_insert(until);
                *entry = (*entry).max(until);
            }
            None => self.global_blocked_until = Some(self.global_blocked_until.map_or(until, |p| p.max(until))),
        }
    }
}

#[derive(Clone)]
pub struct TelegramClient {
    http: Client,
    base_url: String,
    rate: Arc<Mutex<RateState>>,
}

impl TelegramClient {
    pub fn new(api_base: &str, token: &str) -> Result<Self, String> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .tcp_keepalive(Duration::from_secs(30))
            .http2_keep_alive_interval(Duration::from_secs(30))
            .http2_keep_alive_while_idle(true)
            .pool_max_idle_per_host(4)
            .build()
            .map_err(|e| format!("failed to build Telegram HTTP client: {}", e.without_url()))?;
        Ok(Self {
            http,
            base_url: format!("{}/bot{token}", api_base.trim_end_matches('/')),
            rate: Arc::new(Mutex::new(RateState::default())),
        })
    }

    pub async fn get_me(&self) -> Result<BotUser, ApiError> {
        #[derive(Serialize)]
        struct Empty {}
        self.call("getMe", &Empty {}, SHORT_TIMEOUT, None, true, None).await
    }

    pub async fn get_updates(&self, offset: i64, timeout: u64) -> Result<Vec<Update>, ApiError> {
        #[derive(Serialize)]
        struct Req { offset: i64, timeout: u64, allowed_updates: [&'static str; 2] }
        let req = Req { offset, timeout, allowed_updates: ["message", "callback_query"] };
        self.call_once("getUpdates", &req, Duration::from_secs(timeout.saturating_add(15))).await
    }

    pub async fn set_my_commands(&self, commands: &[(&str, &str)]) -> Result<(), ApiError> {
        #[derive(Serialize)]
        struct Cmd<'a> { command: &'a str, description: &'a str }
        #[derive(Serialize)]
        struct Req<'a> { commands: Vec<Cmd<'a>> }
        let req = Req {
            commands: commands.iter().map(|&(command, description)| Cmd { command, description }).collect(),
        };
        let _: IgnoredAny = self.call("setMyCommands", &req, SHORT_TIMEOUT, None, true, None).await?;
        Ok(())
    }

    pub async fn send_message(
        &self,
        params: &SendMessageParams,
        shutdown: Option<&mut watch::Receiver<bool>>,
    ) -> Result<Message, ApiError> {
        self.call("sendMessage", params, SHORT_TIMEOUT, Some(params.chat_id), false, shutdown).await
    }

    pub async fn edit_message_text(
        &self,
        chat_id: i64,
        message_id: i64,
        text: &str,
        reply_markup: Option<&InlineKeyboardMarkup>,
    ) -> Result<(), ApiError> {
        #[derive(Serialize)]
        struct Req<'a> {
            chat_id: i64,
            message_id: i64,
            text: &'a str,
            parse_mode: &'static str,
            link_preview_options: LinkPreviewOptions,
            #[serde(skip_serializing_if = "Option::is_none")]
            reply_markup: Option<&'a InlineKeyboardMarkup>,
        }
        let req = Req {
            chat_id,
            message_id,
            text,
            parse_mode: "HTML",
            link_preview_options: LinkPreviewOptions::disabled(),
            reply_markup,
        };
        match self.call::<_, IgnoredAny>("editMessageText", &req, SHORT_TIMEOUT, None, true, None).await {
            Ok(_) => Ok(()),
            Err(err) if err.description.contains("message is not modified") => Ok(()),
            Err(err) => Err(err),
        }
    }

    pub async fn delete_messages(&self, chat_id: i64, message_ids: &[i64]) -> Result<(), ApiError> {
        if message_ids.is_empty() {
            return Ok(());
        }
        #[derive(Serialize)]
        struct Req<'a> { chat_id: i64, message_ids: &'a [i64] }
        self.wait_rate_limit(None, None).await?;
        match self.call_once::<_, IgnoredAny>("deleteMessages", &Req { chat_id, message_ids }, SHORT_TIMEOUT).await {
            Ok(_) => Ok(()),
            Err(err) if err.is_message_gone() => Ok(()),
            Err(err) => {
                warn!(chat_id, error = %err, "deleteMessages failed");
                Err(err)
            }
        }
    }

    pub async fn answer_callback_query(&self, callback_query_id: &str, text: Option<&str>) {
        #[derive(Serialize)]
        struct Req<'a> {
            callback_query_id: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            text: Option<String>,
        }
        let req = Req { callback_query_id, text: text.map(|t| truncate_toast_utf16(t, 196)) };
        if let Err(err) = self.call_once::<_, IgnoredAny>("answerCallbackQuery", &req, SHORT_TIMEOUT).await {
            warn!(error = %err, "answerCallbackQuery failed");
        }
    }

    async fn wait_rate_limit(
        &self,
        chat_id: Option<i64>,
        shutdown: Option<&mut watch::Receiver<bool>>,
    ) -> Result<(), ApiError> {
        let wait = {
            let now = Instant::now();
            self.rate
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reserve_slot(chat_id, now)
                .saturating_duration_since(now)
        };
        sleep_interruptible(wait, shutdown).await
    }

    async fn call<P: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        payload: &P,
        timeout: Duration,
        chat_id: Option<i64>,
        idempotent: bool,
        mut shutdown: Option<&mut watch::Receiver<bool>>,
    ) -> Result<R, ApiError> {
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            self.wait_rate_limit(chat_id, shutdown.as_deref_mut()).await?;

            let fut = self.call_once(method, payload, timeout);
            let res = match shutdown.as_deref_mut() {
                Some(rx) if *rx.borrow() => return Err(ApiError::shutdown_err()),
                Some(rx) => tokio::select! {
                    out = fut => out,
                    _ = rx.changed() => return Err(ApiError::shutdown_err()),
                },
                None => fut.await,
            };

            match res {
                Ok(val) => return Ok(val),
                Err(err) if err.code == 429 && attempt < 4 => {
                    let wait = err.retry_after.unwrap_or(2).clamp(1, MAX_RETRY_AFTER_SECS);
                    self.rate
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .note_rate_limit(chat_id, wait, Instant::now());
                    warn!("{method} rate limited (429), retrying after {wait}s");
                    sleep_interruptible(Duration::from_secs(wait + 1), shutdown.as_deref_mut()).await?;
                }
                Err(err) if idempotent && (err.code == 0 || err.code >= 500) && attempt < 3 => {
                    let wait = u64::from(attempt) * 2;
                    warn!("{method} transient error ({err}), retrying after {wait}s");
                    sleep_interruptible(Duration::from_secs(wait), shutdown.as_deref_mut()).await?;
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn call_once<P: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        payload: &P,
        timeout: Duration,
    ) -> Result<R, ApiError> {
        let url = format!("{}/{method}", self.base_url);
        let mut resp = self
            .http
            .post(&url)
            .timeout(timeout)
            .json(payload)
            .send()
            .await
            .map_err(|e| ApiError::new(0, e.without_url().to_string()))?;

        let status = resp.status().as_u16();
        if let Some(len) = resp.content_length()
            && len > MAX_TG_BODY_BYTES as u64
        {
            return Err(ApiError::new(status, format!("Telegram response too large ({len} bytes)")));
        }

        let mut buf = Vec::with_capacity(resp.content_length().unwrap_or(0).min(64 * 1024) as usize);
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| ApiError::new(status, e.without_url().to_string()))?
        {
            if buf.len().saturating_add(chunk.len()) > MAX_TG_BODY_BYTES {
                return Err(ApiError::new(status, "Telegram response exceeded 4 MB limit"));
            }
            buf.extend_from_slice(&chunk);
        }

        let body: ApiResponse<R> = serde_json::from_slice(&buf)
            .map_err(|e| ApiError::new(status, format!("invalid JSON response: {e}")))?;

        if body.ok {
            body.result.ok_or_else(|| ApiError::new(status, "missing result field"))
        } else {
            Err(ApiError {
                code: body.error_code.unwrap_or(status),
                description: body.description.unwrap_or_else(|| "unknown error".into()),
                retry_after: body.parameters.and_then(|p| p.retry_after),
                shutdown: false,
            })
        }
    }
}

async fn sleep_interruptible(
    dur: Duration,
    shutdown: Option<&mut watch::Receiver<bool>>,
) -> Result<(), ApiError> {
    if dur.is_zero() {
        return Ok(());
    }
    match shutdown {
        Some(rx) if *rx.borrow() => Err(ApiError::shutdown_err()),
        Some(rx) => tokio::select! {
            _ = tokio::time::sleep(dur) => Ok(()),
            _ = rx.changed() => Err(ApiError::shutdown_err()),
        },
        None => {
            tokio::time::sleep(dur).await;
            Ok(())
        }
    }
}

fn truncate_toast_utf16(s: &str, max_units: usize) -> String {
    let (budget, mut units, mut cut) = (max_units.saturating_sub(1), 0usize, 0usize);
    for (idx, ch) in s.char_indices() {
        let u = ch.len_utf16();
        if units + u <= budget { cut = idx + ch.len_utf8(); }
        units += u;
        if units > max_units {
            let mut out = s[..cut].trim_end().to_string();
            out.push('…');
            return out;
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_enforces_chat_global_and_429_penalty() {
        let mut state = RateState::default();
        let t0 = Instant::now();
        let s1 = state.reserve_slot(Some(100), t0);
        let s2 = state.reserve_slot(Some(100), t0);
        let other = state.reserve_slot(Some(200), t0);
        assert_eq!(s1, t0);
        assert!(s2.duration_since(s1) >= CHAT_PACE);
        assert!(other.duration_since(s1) >= GLOBAL_PACE);
        assert!(other.duration_since(s1) < CHAT_PACE);

        state.note_rate_limit(Some(200), 10, t0);
        assert!(state.reserve_slot(Some(200), t0).duration_since(t0) >= Duration::from_secs(11));
        assert!(state.reserve_slot(None, t0).duration_since(t0) < Duration::from_secs(1));
        assert_eq!(truncate_toast_utf16("abcd", 4), "abcd");
    }

    #[test]
    fn classifies_permanent_chat_errors_and_gone_messages() {
        assert!(ApiError::new(403, "Forbidden: bot was blocked").is_permanent_chat_error());
        let gone = ApiError::new(400, "Bad Request: message to delete not found");
        assert!(gone.is_message_gone() && !gone.is_permanent_chat_error());
    }

    #[tokio::test]
    async fn never_leaks_bot_token_in_error_display() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 5\r\nConnection: close\r\n\r\n<html>").await;
            }
        });
        let secret = "999999:SUPER_SECRET_BOT_TOKEN";
        let client = TelegramClient::new(&format!("http://{addr}"), secret).unwrap();
        let err = client.get_updates(0, 1).await.unwrap_err();
        assert!(!err.to_string().contains(secret));

        let dead = TelegramClient::new("http://127.0.0.1:1", secret).unwrap();
        let err2 = dead.get_updates(0, 1).await.unwrap_err();
        assert!(!err2.to_string().contains(secret));
        srv.abort();
    }
}

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::feed::FeedCandidate;

pub const MAX_SUBSCRIPTIONS_PER_USER: usize = 30;
pub const MAX_RULES_PER_SUBSCRIPTION: usize = 30;

const SUB_VIEW_SELECT: &str = "SELECT s.id, f.url, f.title, f.fail_count, f.last_error,
        (SELECT COUNT(*) FROM rules r WHERE r.sub_id = s.id)
 FROM subscriptions s JOIN feeds f ON f.id = s.feed_id";

const CLEAR_PANEL_SQL: &str =
    "panel_message_id = NULL, state_json = NULL, expires_at = 0, updated_at = 0";

#[derive(Debug, Clone)]
pub struct FeedRow {
    pub id: i64,
    pub url: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub body_hash: Option<String>,
    pub fail_count: i64,
}

#[derive(Debug, Clone)]
pub struct FeedSubscriber {
    pub id: i64,
    pub chat_id: i64,
    pub feed_url: String,
    pub feed_title: String,
}

impl FeedSubscriber {
    pub fn display_name(&self) -> &str {
        if self.feed_title.trim().is_empty() { &self.feed_url } else { &self.feed_title }
    }
}

#[derive(Debug, Clone)]
pub struct SubscriptionView {
    pub id: i64,
    pub feed_url: String,
    pub feed_title: String,
    pub fail_count: i64,
    pub last_error: Option<String>,
    pub rule_count: i64,
}

impl SubscriptionView {
    pub fn display_name(&self) -> &str {
        if self.feed_title.trim().is_empty() { &self.feed_url } else { &self.feed_title }
    }
}

#[derive(Debug, Clone)]
pub struct RuleRow {
    pub id: i64,
    pub pattern: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PanelState {
    Home { page: usize },
    SubDetail { sub_id: i64, page: usize },
    DeleteConfirm { sub_id: i64, page: usize },
    AddFeed,
    AddRules { sub_id: i64, page: usize },
    PickFeed {
        candidates: Vec<FeedCandidate>,
        origin_is_private: bool,
    },
}

pub struct UpsertSub<'a> {
    pub chat_id: i64,
    pub url: &'a str,
    pub title: &'a str,
    pub etag: Option<&'a str>,
    pub last_modified: Option<&'a str>,
    pub body_hash: Option<&'a str>,
    pub seed_keys: &'a [&'a str],
    pub now: i64,
    pub next_fetch_at: i64,
}

pub struct FetchSuccessUpdate<'a> {
    pub feed_id: i64,
    pub title: &'a str,
    pub permanent_url: Option<&'a str>,
    pub etag: Option<&'a str>,
    pub last_modified: Option<&'a str>,
    pub body_hash: Option<&'a str>,
    pub save_validators: bool,
    pub next_fetch_at: i64,
}

impl PanelState {
    pub fn is_pending_input(&self) -> bool {
        matches!(self, Self::AddFeed | Self::AddRules { .. } | Self::PickFeed { .. })
    }
}

#[derive(Debug, Clone)]
pub struct UiSession {
    pub panel_message_id: Option<i64>,
    pub state: Option<PanelState>,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddSubscriptionError {
    LimitReached { max: usize },
    Storage(String),
}

impl From<rusqlite::Error> for AddSubscriptionError {
    fn from(e: rusqlite::Error) -> Self { Self::Storage(e.to_string()) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddRulesError {
    NotFound,
    LimitExceeded { existing: usize, incoming_new: usize, max: usize },
    Storage(String),
}

impl From<rusqlite::Error> for AddRulesError {
    fn from(e: rusqlite::Error) -> Self { Self::Storage(e.to_string()) }
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    rules_version: Arc<AtomicU64>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create data directory: {e}"))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("failed to open sqlite db: {e}"))?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|e| format!("failed to open in-memory sqlite db: {e}"))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.set_prepared_statement_cache_capacity(32);
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA auto_vacuum = INCREMENTAL;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -1024;
             PRAGMA mmap_size = 0;
             PRAGMA journal_size_limit = 4194304;
             PRAGMA user_version = 1;

             CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS feeds (
                 id INTEGER PRIMARY KEY,
                 url TEXT NOT NULL UNIQUE,
                 title TEXT NOT NULL DEFAULT '',
                 etag TEXT, last_modified TEXT, body_hash TEXT,
                 next_fetch_at INTEGER NOT NULL DEFAULT 0,
                 fail_count INTEGER NOT NULL DEFAULT 0, last_error TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_feeds_next_fetch ON feeds(next_fetch_at);

             CREATE TABLE IF NOT EXISTS subscriptions (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 chat_id INTEGER NOT NULL,
                 feed_id INTEGER NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
                 created_at INTEGER NOT NULL,
                 UNIQUE(chat_id, feed_id)
             );
             CREATE INDEX IF NOT EXISTS idx_subs_feed_id ON subscriptions(feed_id);

             CREATE TABLE IF NOT EXISTS rules (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 sub_id INTEGER NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
                 pattern TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 UNIQUE(sub_id, pattern)
             );

             CREATE TABLE IF NOT EXISTS seen (
                 sub_id INTEGER NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
                 item_key TEXT NOT NULL,
                 seen_at INTEGER NOT NULL,
                 PRIMARY KEY (sub_id, item_key)
             );
             CREATE INDEX IF NOT EXISTS idx_seen_at ON seen(seen_at);

             CREATE TABLE IF NOT EXISTS ui_sessions (
                 chat_id INTEGER PRIMARY KEY,
                 panel_message_id INTEGER,
                 state_json TEXT,
                 expires_at INTEGER NOT NULL DEFAULT 0,
                 updated_at INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS idx_ui_sessions_idle
                 ON ui_sessions(updated_at)
                 WHERE panel_message_id IS NOT NULL AND updated_at > 0;",
        )
        .map_err(|e| format!("failed to initialize sqlite schema: {e}"))?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            rules_version: Arc::new(AtomicU64::new(1)),
        })
    }

    pub fn rules_version(&self) -> u64 {
        self.rules_version.load(Ordering::Acquire)
    }

    fn bump_rules_version(&self) {
        self.rules_version.fetch_add(1, Ordering::Release);
    }

    fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T, String> {
        let conn = self.conn.lock().map_err(|_| "database mutex poisoned".to_string())?;
        f(&conn).map_err(|e| e.to_string())
    }

    fn with_write_tx<T>(&self, f: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>) -> Result<T, String> {
        let mut conn = self.conn.lock().map_err(|_| "database mutex poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let out = f(&tx).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(out)
    }

    fn with_tx<T, E: From<rusqlite::Error>>(
        &self,
        poison_err: fn(String) -> E,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut conn = self.conn.lock().map_err(|_| poison_err("database mutex poisoned".into()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    pub fn get_meta_i64(&self, key: &str) -> Result<Option<i64>, String> {
        self.with_conn(|c| {
            let val: Option<String> = c
                .prepare_cached("SELECT value FROM meta WHERE key = ?1")?
                .query_row(params![key], |r| r.get(0))
                .optional()?;
            Ok(val.and_then(|s| s.parse::<i64>().ok()))
        })
    }

    pub fn set_meta_i64(&self, key: &str, value: i64) -> Result<(), String> {
        self.with_conn(|c| {
            c.prepare_cached(
                "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            )?
            .execute(params![key, value.to_string()])?;
            Ok(())
        })
    }

    pub fn filter_seen_and_touch(&self, sub_id: i64, keys: &[&str], now: i64) -> Result<HashSet<String>, String> {
        if keys.is_empty() {
            return Ok(HashSet::new());
        }
        self.with_write_tx(|tx| {
            let mut found = HashSet::with_capacity(keys.len());
            for chunk in keys.chunks(200) {
                let ph = std::iter::repeat_n("?", chunk.len()).collect::<Vec<_>>().join(",");
                let mut stmt = tx.prepare(&format!(
                    "SELECT item_key FROM seen WHERE sub_id = ?1 AND item_key IN ({ph})"
                ))?;
                let mut bind: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() + 1);
                bind.push(&sub_id);
                for k in chunk { bind.push(k); }
                for row in stmt.query_map(params_from_iter(bind), |r| r.get::<_, String>(0))? {
                    found.insert(row?);
                }
            }
            if !found.is_empty() {
                let mut upd = tx.prepare_cached("UPDATE seen SET seen_at = ?1 WHERE sub_id = ?2 AND item_key = ?3")?;
                for key in &found {
                    upd.execute(params![now, sub_id, key])?;
                }
            }
            Ok(found)
        })
    }

    pub fn upsert_seen_batch(&self, sub_id: i64, keys: &[&str], now: i64) -> Result<(), String> {
        if keys.is_empty() {
            return Ok(());
        }
        self.with_write_tx(|tx| insert_seen_keys(tx, sub_id, keys, now))
    }

    pub fn count_subscriptions(&self, chat_id: i64) -> Result<usize, String> {
        self.with_conn(|c| {
            let n: i64 = c
                .prepare_cached("SELECT COUNT(*) FROM subscriptions WHERE chat_id = ?1")?
                .query_row(params![chat_id], |r| r.get(0))?;
            Ok(n.max(0) as usize)
        })
    }

    #[cfg(test)]
    pub fn count_rules(&self, sub_id: i64) -> Result<usize, String> {
        self.with_conn(|c| {
            let n: i64 = c
                .prepare_cached("SELECT COUNT(*) FROM rules WHERE sub_id = ?1")?
                .query_row(params![sub_id], |r| r.get(0))?;
            Ok(n.max(0) as usize)
        })
    }

    pub fn find_subscription_by_url(&self, chat_id: i64, url: &str) -> Result<Option<i64>, String> {
        self.with_conn(|c| {
            c.prepare_cached(
                "SELECT s.id FROM subscriptions s JOIN feeds f ON f.id = s.feed_id WHERE s.chat_id = ?1 AND f.url = ?2",
            )?
            .query_row(params![chat_id, url], |r| r.get(0))
            .optional()
        })
    }

    pub fn upsert_subscription(&self, req: UpsertSub<'_>) -> Result<(i64, bool), AddSubscriptionError> {
        self.with_tx(AddSubscriptionError::Storage, |tx| {
            let existing_feed: Option<i64> = tx
                .query_row("SELECT id FROM feeds WHERE url = ?1", params![req.url], |r| r.get(0))
                .optional()?;

            let refresh = |feed_id: i64| -> rusqlite::Result<()> {
                tx.execute(
                    "UPDATE feeds SET title = CASE WHEN ?1 != '' THEN ?1 ELSE title END,
                        etag = COALESCE(?2, etag), last_modified = COALESCE(?3, last_modified),
                        body_hash = COALESCE(?4, body_hash), next_fetch_at = ?5,
                        fail_count = 0, last_error = NULL WHERE id = ?6",
                    params![req.title, req.etag, req.last_modified, req.body_hash, req.next_fetch_at, feed_id],
                )?;
                Ok(())
            };

            if let Some(feed_id) = existing_feed
                && let Some(sub_id) = tx
                    .query_row(
                        "SELECT id FROM subscriptions WHERE chat_id = ?1 AND feed_id = ?2",
                        params![req.chat_id, feed_id],
                        |r| r.get(0),
                    )
                    .optional()?
            {
                refresh(feed_id)?;
                return Ok((sub_id, false));
            }

            let cur: i64 = tx.query_row(
                "SELECT COUNT(*) FROM subscriptions WHERE chat_id = ?1",
                params![req.chat_id],
                |r| r.get(0),
            )?;
            if cur.max(0) as usize >= MAX_SUBSCRIPTIONS_PER_USER {
                return Err(AddSubscriptionError::LimitReached { max: MAX_SUBSCRIPTIONS_PER_USER });
            }

            let feed_id = match existing_feed {
                Some(id) => {
                    refresh(id)?;
                    id
                }
                None => {
                    tx.execute(
                        "INSERT INTO feeds (url, title, etag, last_modified, body_hash, next_fetch_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![req.url, req.title, req.etag, req.last_modified, req.body_hash, req.next_fetch_at],
                    )?;
                    tx.last_insert_rowid()
                }
            };

            tx.execute(
                "INSERT INTO subscriptions (chat_id, feed_id, created_at) VALUES (?1, ?2, ?3)",
                params![req.chat_id, feed_id, req.now],
            )?;
            let sub_id = tx.last_insert_rowid();
            if !req.seed_keys.is_empty() {
                insert_seen_keys(tx, sub_id, req.seed_keys, req.now)?;
            }
            Ok((sub_id, true))
        })
    }

    pub fn delete_subscription(&self, chat_id: i64, sub_id: i64) -> Result<bool, String> {
        let deleted = self.with_write_tx(|tx| {
            let Some(feed_id): Option<i64> = tx
                .query_row(
                    "SELECT feed_id FROM subscriptions WHERE id = ?1 AND chat_id = ?2",
                    params![sub_id, chat_id],
                    |r| r.get(0),
                )
                .optional()?
            else {
                return Ok(false);
            };
            tx.execute("DELETE FROM subscriptions WHERE id = ?1 AND chat_id = ?2", params![sub_id, chat_id])?;
            tx.execute(
                "DELETE FROM feeds WHERE id = ?1 AND NOT EXISTS (SELECT 1 FROM subscriptions WHERE feed_id = ?1)",
                params![feed_id],
            )?;
            Ok(true)
        })?;
        if deleted {
            self.bump_rules_version();
        }
        Ok(deleted)
    }

    pub fn list_subscriptions(&self, chat_id: i64) -> Result<Vec<SubscriptionView>, String> {
        self.with_conn(|c| {
            let mut stmt = c.prepare_cached(&format!("{SUB_VIEW_SELECT} WHERE s.chat_id = ?1 ORDER BY s.id ASC"))?;
            stmt.query_map(params![chat_id], map_sub_view)?.collect()
        })
    }

    pub fn get_subscription(&self, chat_id: i64, sub_id: i64) -> Result<Option<SubscriptionView>, String> {
        self.with_conn(|c| {
            c.prepare_cached(&format!("{SUB_VIEW_SELECT} WHERE s.chat_id = ?1 AND s.id = ?2"))?
                .query_row(params![chat_id, sub_id], map_sub_view)
                .optional()
        })
    }

    pub fn list_rules(&self, sub_id: i64) -> Result<Vec<RuleRow>, String> {
        self.with_conn(|c| {
            let mut stmt = c.prepare_cached("SELECT id, pattern FROM rules WHERE sub_id = ?1 ORDER BY id ASC")?;
            stmt.query_map(params![sub_id], |r| Ok(RuleRow { id: r.get(0)?, pattern: r.get(1)? }))?
                .collect()
        })
    }

    pub fn add_rules(&self, chat_id: i64, sub_id: i64, patterns: &[String], now: i64) -> Result<usize, AddRulesError> {
        let added = self.with_tx(AddRulesError::Storage, |tx| {
            let owned: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM subscriptions WHERE id = ?1 AND chat_id = ?2",
                    params![sub_id, chat_id],
                    |r| r.get(0),
                )
                .optional()?;
            if owned.is_none() {
                return Err(AddRulesError::NotFound);
            }
            let existing_set: HashSet<String> = tx
                .prepare_cached("SELECT pattern FROM rules WHERE sub_id = ?1")?
                .query_map(params![sub_id], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;

            let (mut new_pats, mut seen) = (Vec::new(), HashSet::new());
            for p in patterns {
                if !existing_set.contains(p.as_str()) && seen.insert(p.as_str()) {
                    new_pats.push(p.as_str());
                }
            }
            if existing_set.len() + new_pats.len() > MAX_RULES_PER_SUBSCRIPTION {
                return Err(AddRulesError::LimitExceeded {
                    existing: existing_set.len(),
                    incoming_new: new_pats.len(),
                    max: MAX_RULES_PER_SUBSCRIPTION,
                });
            }
            let mut ins = tx.prepare_cached("INSERT INTO rules (sub_id, pattern, created_at) VALUES (?1, ?2, ?3)")?;
            for p in &new_pats {
                ins.execute(params![sub_id, p, now])?;
            }
            Ok(new_pats.len())
        })?;
        if added > 0 {
            self.bump_rules_version();
        }
        Ok(added)
    }

    pub fn delete_rule(&self, chat_id: i64, sub_id: i64, rule_id: i64) -> Result<bool, String> {
        let changed = self.with_conn(|c| {
            c.prepare_cached(
                "DELETE FROM rules WHERE id = ?1 AND sub_id = ?2
                 AND EXISTS (SELECT 1 FROM subscriptions WHERE id = ?2 AND chat_id = ?3)",
            )?
            .execute(params![rule_id, sub_id, chat_id])
        })?;
        if changed > 0 {
            self.bump_rules_version();
        }
        Ok(changed > 0)
    }

    pub fn due_feeds(&self, now: i64) -> Result<Vec<FeedRow>, String> {
        self.with_conn(|c| {
            let mut stmt = c.prepare_cached(
                "SELECT f.id, f.url, f.etag, f.last_modified, f.body_hash, f.fail_count
                 FROM feeds f
                 WHERE f.next_fetch_at <= ?1
                   AND EXISTS (SELECT 1 FROM subscriptions s JOIN rules r ON r.sub_id = s.id WHERE s.feed_id = f.id)
                 ORDER BY f.next_fetch_at ASC",
            )?;
            stmt.query_map(params![now], |r| {
                Ok(FeedRow {
                    id: r.get(0)?,
                    url: r.get(1)?,
                    etag: r.get(2)?,
                    last_modified: r.get(3)?,
                    body_hash: r.get(4)?,
                    fail_count: r.get(5)?,
                })
            })?
            .collect()
        })
    }

    pub fn subscriptions_for_feed(&self, feed_id: i64) -> Result<Vec<FeedSubscriber>, String> {
        self.with_conn(|c| {
            let mut stmt = c.prepare_cached(
                "SELECT s.id, s.chat_id, f.url, f.title FROM subscriptions s JOIN feeds f ON f.id = s.feed_id WHERE s.feed_id = ?1",
            )?;
            stmt.query_map(params![feed_id], |r| {
                Ok(FeedSubscriber {
                    id: r.get(0)?,
                    chat_id: r.get(1)?,
                    feed_url: r.get(2)?,
                    feed_title: r.get(3)?,
                })
            })?
            .collect()
        })
    }

    pub fn record_fetch_success(&self, upd: FetchSuccessUpdate<'_>) -> Result<(), String> {
        let (e, lm, bh) = if upd.save_validators {
            (upd.etag, upd.last_modified, upd.body_hash)
        } else {
            (None, None, None)
        };
        self.with_write_tx(|tx| {
            tx.prepare_cached(
                "UPDATE feeds SET title = CASE WHEN ?1 != '' THEN ?1 ELSE title END,
                    etag = ?2, last_modified = ?3, body_hash = ?4, next_fetch_at = ?5,
                    fail_count = 0, last_error = NULL WHERE id = ?6",
            )?
            .execute(params![upd.title, e, lm, bh, upd.next_fetch_at, upd.feed_id])?;
            maybe_update_feed_url(tx, upd.feed_id, upd.permanent_url)
        })
    }

    pub fn record_fetch_not_modified(
        &self,
        feed_id: i64,
        permanent_url: Option<&str>,
        etag: Option<&str>,
        last_modified: Option<&str>,
        next_fetch_at: i64,
    ) -> Result<(), String> {
        self.with_write_tx(|tx| {
            tx.prepare_cached(
                "UPDATE feeds SET etag = COALESCE(?1, etag), last_modified = COALESCE(?2, last_modified),
                    next_fetch_at = ?3, fail_count = 0, last_error = NULL WHERE id = ?4",
            )?
            .execute(params![etag, last_modified, next_fetch_at, feed_id])?;
            maybe_update_feed_url(tx, feed_id, permanent_url)
        })
    }

    pub fn record_fetch_error(&self, feed_id: i64, error: &str, next_fetch_at: i64) -> Result<(), String> {
        self.with_conn(|c| {
            c.prepare_cached("UPDATE feeds SET next_fetch_at = ?1, fail_count = fail_count + 1, last_error = ?2 WHERE id = ?3")?
                .execute(params![next_fetch_at, error, feed_id])?;
            Ok(())
        })
    }

    pub fn prune_seen(&self, cutoff_ts: i64) -> Result<usize, String> {
        self.with_conn(|c| c.prepare_cached("DELETE FROM seen WHERE seen_at < ?1")?.execute(params![cutoff_ts]))
    }

    pub fn maintain_db(&self) -> Result<(), String> {
        self.with_conn(|c| {
            c.execute_batch("PRAGMA incremental_vacuum(200); PRAGMA wal_checkpoint(PASSIVE); PRAGMA optimize;")
        })
    }

    pub fn get_session(&self, chat_id: i64) -> Result<Option<UiSession>, String> {
        self.with_conn(|c| {
            c.prepare_cached("SELECT panel_message_id, state_json, expires_at FROM ui_sessions WHERE chat_id = ?1")?
                .query_row(params![chat_id], |r| {
                    let json: Option<String> = r.get(1)?;
                    Ok(UiSession {
                        panel_message_id: r.get(0)?,
                        state: json.as_deref().and_then(|s| serde_json::from_str(s).ok()),
                        expires_at: r.get(2)?,
                    })
                })
                .optional()
        })
    }

    pub fn save_panel(
        &self,
        chat_id: i64,
        panel_id: i64,
        cas: bool,
        state: &PanelState,
        expires_at: i64,
        now: i64,
    ) -> Result<bool, String> {
        let json = serde_json::to_string(state).map_err(|e| e.to_string())?;
        let changed = self.with_conn(|c| {
            if cas {
                c.prepare_cached(
                    "UPDATE ui_sessions SET state_json = ?1, expires_at = ?2, updated_at = ?3 WHERE chat_id = ?4 AND panel_message_id = ?5",
                )?
                .execute(params![json, expires_at, now, chat_id, panel_id])
            } else {
                c.prepare_cached(
                    "INSERT INTO ui_sessions (chat_id, panel_message_id, state_json, expires_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(chat_id) DO UPDATE SET
                       panel_message_id = excluded.panel_message_id, state_json = excluded.state_json,
                       expires_at = excluded.expires_at, updated_at = excluded.updated_at",
                )?
                .execute(params![chat_id, panel_id, json, expires_at, now])
            }
        })?;
        Ok(changed > 0)
    }

    pub fn clear_panel(
        &self,
        chat_id: i64,
        expected_panel_id: Option<i64>,
        max_updated_at: Option<i64>,
    ) -> Result<bool, String> {
        let changed = self.with_conn(|c| match (expected_panel_id, max_updated_at) {
            (Some(pid), Some(cutoff)) => c
                .prepare_cached(&format!(
                    "UPDATE ui_sessions SET {CLEAR_PANEL_SQL} WHERE chat_id = ?1 AND panel_message_id = ?2 AND updated_at > 0 AND updated_at <= ?3"
                ))?
                .execute(params![chat_id, pid, cutoff]),
            (Some(pid), None) => c
                .prepare_cached(&format!(
                    "UPDATE ui_sessions SET {CLEAR_PANEL_SQL} WHERE chat_id = ?1 AND panel_message_id = ?2"
                ))?
                .execute(params![chat_id, pid]),
            _ => c
                .prepare_cached(&format!("UPDATE ui_sessions SET {CLEAR_PANEL_SQL} WHERE chat_id = ?1"))?
                .execute(params![chat_id]),
        })?;
        Ok(changed > 0)
    }

    pub fn expired_panels(&self, idle_cutoff: i64) -> Result<Vec<(i64, i64)>, String> {
        self.with_conn(|c| {
            let mut stmt = c.prepare_cached(
                "SELECT chat_id, panel_message_id FROM ui_sessions WHERE panel_message_id IS NOT NULL AND updated_at > 0 AND updated_at <= ?1",
            )?;
            stmt.query_map(params![idle_cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
        })
    }

    pub fn idle_panel_for_push(&self, chat_id: i64, idle_cutoff: i64, now: i64) -> Result<Option<i64>, String> {
        self.with_conn(|c| {
            let row: Option<(i64, Option<String>, i64)> = c
                .prepare_cached(
                    "SELECT panel_message_id, state_json, expires_at FROM ui_sessions
                     WHERE chat_id = ?1 AND panel_message_id IS NOT NULL AND updated_at > 0 AND updated_at <= ?2",
                )?
                .query_row(params![chat_id, idle_cutoff], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .optional()?;
            let Some((pid, json, exp)) = row else { return Ok(None); };
            let active_pending = json
                .as_deref()
                .and_then(|s| serde_json::from_str::<PanelState>(s).ok())
                .is_some_and(|st| st.is_pending_input() && exp >= now);
            Ok((!active_pending).then_some(pid))
        })
    }
}

fn insert_seen_keys(tx: &Transaction<'_>, sub_id: i64, keys: &[&str], now: i64) -> rusqlite::Result<()> {
    let mut stmt = tx.prepare_cached(
        "INSERT INTO seen (sub_id, item_key, seen_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(sub_id, item_key) DO UPDATE SET seen_at = excluded.seen_at",
    )?;
    for &key in keys {
        stmt.execute(params![sub_id, key, now])?;
    }
    Ok(())
}

fn maybe_update_feed_url(tx: &Transaction<'_>, feed_id: i64, permanent_url: Option<&str>) -> rusqlite::Result<()> {
    let Some(new_url) = permanent_url else { return Ok(()); };
    let conflict: Option<i64> = tx
        .query_row("SELECT id FROM feeds WHERE url = ?1 AND id != ?2", params![new_url, feed_id], |r| r.get(0))
        .optional()?;
    if conflict.is_none() {
        tx.execute("UPDATE feeds SET url = ?1 WHERE id = ?2", params![new_url, feed_id])?;
    }
    Ok(())
}

fn map_sub_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<SubscriptionView> {
    Ok(SubscriptionView {
        id: r.get(0)?,
        feed_url: r.get(1)?,
        feed_title: r.get(2)?,
        fail_count: r.get(3)?,
        last_error: r.get(4)?,
        rule_count: r.get(5)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn upsert_basic(store: &Store, chat_id: i64, url: &str, title: &str, keys: &[&str], now: i64) -> Result<(i64, bool), AddSubscriptionError> {
        store.upsert_subscription(UpsertSub {
            chat_id,
            url,
            title,
            etag: None,
            last_modified: None,
            body_hash: None,
            seed_keys: keys,
            now,
            next_fetch_at: now + 180,
        })
    }

    #[test]
    fn subscription_lifecycle_atomic_seed_and_orphan_pruning() {
        let store = Store::open_in_memory().unwrap();
        let (s1, c1) = upsert_basic(&store, 100, "https://example.com/rss", "Ex", &["k1", "k2"], 10).unwrap();
        assert!(c1);
        let hit = store.filter_seen_and_touch(s1, &["k1", "k3"], 20).unwrap();
        assert!(hit.contains("k1") && !hit.contains("k3"));

        let (s2, c2) = upsert_basic(&store, 200, "https://example.com/rss", "Ex", &[], 10).unwrap();
        assert!(c2 && s1 != s2);
        assert!(!store.delete_subscription(200, s1).unwrap());
        assert!(store.delete_subscription(100, s1).unwrap());
        assert!(store.delete_subscription(200, s2).unwrap());
        assert!(store.due_feeds(999).unwrap().is_empty());
    }

    #[test]
    fn filter_seen_and_touch_prevents_30_day_repush_of_active_items() {
        let store = Store::open_in_memory().unwrap();
        let (sub_id, _) = upsert_basic(&store, 100, "https://slow.example/rss", "Slow", &["active", "gone"], 1_000).unwrap();
        let day25 = 1_000 + 25 * 86_400;
        assert!(store.filter_seen_and_touch(sub_id, &["active"], day25).unwrap().contains("active"));

        assert_eq!(store.prune_seen(1_000 + 86_400).unwrap(), 1);
        let after = store.filter_seen_and_touch(sub_id, &["active", "gone"], day25 + 6 * 86_400).unwrap();
        assert!(after.contains("active") && !after.contains("gone"));
    }

    #[test]
    fn enforces_subscription_and_atomic_rule_limits() {
        let store = Store::open_in_memory().unwrap();
        for i in 0..MAX_SUBSCRIPTIONS_PER_USER {
            upsert_basic(&store, 100, &format!("https://example.com/f-{i}"), "F", &[], 10).unwrap();
        }
        assert_eq!(
            upsert_basic(&store, 100, "https://example.com/overflow", "O", &[], 10).unwrap_err(),
            AddSubscriptionError::LimitReached { max: MAX_SUBSCRIPTIONS_PER_USER }
        );
        let sub_id = store.find_subscription_by_url(100, "https://example.com/f-0").unwrap().unwrap();
        let init: Vec<String> = (0..28).map(|i| format!("r{i}")).collect();
        let v0 = store.rules_version();
        assert_eq!(store.add_rules(100, sub_id, &init, 10).unwrap(), 28);
        assert!(store.rules_version() > v0);
        assert_eq!(
            store.add_rules(100, sub_id, &["r0".into(), "n1".into(), "n2".into(), "n3".into()], 10).unwrap_err(),
            AddRulesError::LimitExceeded { existing: 28, incoming_new: 3, max: MAX_RULES_PER_SUBSCRIPTION }
        );
        assert_eq!(store.count_rules(sub_id).unwrap(), 28);
    }

    #[test]
    fn panel_cas_expiry_push_yield_and_meta_offset() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.get_meta_i64("update_offset").unwrap(), None);
        store.set_meta_i64("update_offset", 42).unwrap();
        assert_eq!(store.get_meta_i64("update_offset").unwrap(), Some(42));

        store.save_panel(100, 10, false, &PanelState::Home { page: 0 }, 0, 1_000).unwrap();
        assert!(!store.save_panel(100, 999, true, &PanelState::AddFeed, 1_300, 1_010).unwrap());
        assert!(store.save_panel(100, 10, true, &PanelState::AddFeed, 1_300, 1_010).unwrap());
        assert_eq!(store.idle_panel_for_push(100, 1_100, 1_200).unwrap(), None);
        assert_eq!(store.idle_panel_for_push(100, 1_100, 1_301).unwrap(), Some(10));
        assert!(store.clear_panel(100, Some(10), Some(1_100)).unwrap());
        assert_eq!(store.get_session(100).unwrap().unwrap().panel_message_id, None);
    }

    #[test]
    fn query_plans_use_indexes_without_temp_btrees() {
        let store = Store::open_in_memory().unwrap();
        let plan = store
            .with_conn(|c| {
                let mut stmt = c.prepare(
                    "EXPLAIN QUERY PLAN
                     SELECT f.id, f.url, f.etag, f.last_modified, f.body_hash, f.fail_count
                     FROM feeds f
                     WHERE f.next_fetch_at <= 100
                       AND EXISTS (SELECT 1 FROM subscriptions s JOIN rules r ON r.sub_id = s.id WHERE s.feed_id = f.id)
                     ORDER BY f.next_fetch_at ASC",
                )?;
                let lines: Vec<String> = stmt
                    .query_map([], |r| r.get::<_, String>(3))?
                    .collect::<rusqlite::Result<_>>()?;
                Ok(lines.join("\n"))
            })
            .unwrap();
        assert!(plan.contains("idx_feeds_next_fetch"), "plan={plan}");
        assert!(plan.contains("idx_subs_feed_id"), "plan={plan}");
        assert!(!plan.contains("TEMP B-TREE"), "plan={plan}");
    }
}

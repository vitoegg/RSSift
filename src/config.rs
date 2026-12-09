use std::collections::HashSet;
use std::env::{self, VarError};
use std::fmt;
use std::path::PathBuf;

use tracing::warn;
use url::Url;

const DEFAULT_INTERVAL: u64 = 180;
const MIN_INTERVAL: u64 = 15;
const MAX_INTERVAL: u64 = 604_800;

pub struct Config {
    pub bot_token: String,
    pub allowed_user_ids: HashSet<i64>,
    pub update_interval_secs: u64,
    pub data_dir: PathBuf,
    pub telegram_api_base: String,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("bot_token", &"[REDACTED]")
            .field("allowed_user_ids", &self.allowed_user_ids)
            .field("update_interval_secs", &self.update_interval_secs)
            .field("data_dir", &self.data_dir)
            .field("telegram_api_base", &self.telegram_api_base)
            .finish()
    }
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let bot_token = env_trimmed("TELEGRAM_BOT_TOKEN")?
            .ok_or_else(|| "TELEGRAM_BOT_TOKEN is required".to_string())?;
        let raw_users = env_trimmed("ALLOWED_USER_IDS")?
            .ok_or_else(|| "ALLOWED_USER_IDS is required".to_string())?;
        let allowed_user_ids = parse_user_ids(&raw_users)?;

        let raw_interval = match env_trimmed("UPDATE_INTERVAL")? {
            Some(v) => v
                .parse::<u64>()
                .map_err(|_| format!("invalid integer for UPDATE_INTERVAL: {v}"))?,
            None => DEFAULT_INTERVAL,
        };
        let update_interval_secs = raw_interval.clamp(MIN_INTERVAL, MAX_INTERVAL);
        if update_interval_secs != raw_interval {
            warn!(requested = raw_interval, clamped = update_interval_secs, "UPDATE_INTERVAL clamped");
        }

        let data_dir = env_trimmed("DATA_DIR")?
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/app/data"));
        let telegram_api_base = match env_trimmed("TELEGRAM_API_BASE")? {
            Some(raw) => validate_api_base(&raw)?,
            None => "https://api.telegram.org".to_string(),
        };

        Ok(Self { bot_token, allowed_user_ids, update_interval_secs, data_dir, telegram_api_base })
    }
}

fn env_trimmed(key: &str) -> Result<Option<String>, String> {
    match env::var(key) {
        Ok(v) => Ok((!v.trim().is_empty()).then(|| v.trim().to_string())),
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => Err(format!("{key} contains invalid UTF-8")),
    }
}

fn validate_api_base(raw: &str) -> Result<String, String> {
    let parsed = Url::parse(raw).map_err(|_| format!("invalid TELEGRAM_API_BASE URL: {raw}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(format!("invalid TELEGRAM_API_BASE URL: {raw}"));
    }
    Ok(raw.trim_end_matches('/').to_string())
}

fn parse_user_ids(raw: &str) -> Result<HashSet<i64>, String> {
    let mut ids = HashSet::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let id = part
            .parse::<i64>()
            .map_err(|_| format!("invalid user id in ALLOWED_USER_IDS: {part}"))?;
        if id <= 0 {
            return Err(format!("user id in ALLOWED_USER_IDS must be positive: {id}"));
        }
        ids.insert(id);
    }
    if ids.is_empty() {
        return Err("ALLOWED_USER_IDS must contain at least one positive user id".to_string());
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_user_ids_and_rejects_non_positive_or_invalid() {
        let ids = parse_user_ids("123, 456 , ,789").unwrap();
        assert_eq!(ids, HashSet::from([123, 456, 789]));
        assert!(parse_user_ids("  , ").is_err());
        assert!(parse_user_ids("abc").is_err());
        assert!(parse_user_ids("0").is_err());
        assert!(parse_user_ids("-100123").is_err());
    }

    #[test]
    fn validates_api_base_and_masks_debug_token() {
        assert_eq!(validate_api_base("https://api.telegram.org/").unwrap(), "https://api.telegram.org");
        assert!(validate_api_base("ftp://example.com").is_err());
        let cfg = Config {
            bot_token: "123:SECRET".into(),
            allowed_user_ids: HashSet::from([42]),
            update_interval_secs: 180,
            data_dir: PathBuf::from("/tmp"),
            telegram_api_base: "https://api.telegram.org".into(),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("SECRET") && dbg.contains("[REDACTED]"));
    }
}

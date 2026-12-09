mod config;
mod feed;
mod scheduler;
mod store;
mod telegram;

use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::feed::Fetcher;
use crate::scheduler::Scheduler;
use crate::store::Store;
use crate::telegram::TelegramClient;
use crate::telegram::bot::BotApp;

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn main() -> ExitCode {
    if matches!(std::env::args().nth(1).as_deref(), Some("-V" | "--version")) {
        println!("rssift {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();

    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(4)
        .build()
    else {
        error!("failed to build tokio runtime");
        return ExitCode::FAILURE;
    };

    match rt.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!("{err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let Config {
        bot_token,
        allowed_user_ids,
        update_interval_secs,
        data_dir,
        telegram_api_base,
    } = Config::from_env().map_err(|e| format!("configuration error: {e}"))?;

    let store = Store::open(&data_dir.join("rssift.db")).map_err(|e| format!("store error: {e}"))?;
    let fetcher = Fetcher::new().map_err(|e| format!("fetcher init error: {e}"))?;
    let telegram = TelegramClient::new(&telegram_api_base, &bot_token)
        .map_err(|e| format!("telegram client init error: {e}"))?;
    drop(bot_token);

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_shutdown_signal().await;
        info!("shutdown signal received");
        let _ = shutdown_tx.send(true);
        wait_shutdown_signal().await;
        warn!("second shutdown signal received, exiting immediately");
        std::process::exit(130);
    });

    let me = tokio::select! {
        res = telegram.get_me() => res.map_err(|e| format!("failed to verify bot token via getMe: {e}"))?,
        _ = shutdown_rx.changed() => return Ok(()),
    };
    info!(bot_id = me.id, username = me.username.as_deref().unwrap_or("unknown"), "connected to Telegram Bot API");

    tokio::select! {
        res = telegram.set_my_commands(&[("start", "[RSSift] 管理订阅与规则")]) => {
            if let Err(err) = res { warn!("failed to register commands: {err}"); }
        }
        _ = shutdown_rx.changed() => return Ok(()),
    }

    let scheduler = Scheduler::new(update_interval_secs, store.clone(), fetcher.clone(), telegram.clone());
    let bot_app = BotApp::new(allowed_user_ids, update_interval_secs, me.username, store, fetcher, telegram);

    let sched_rx = shutdown_rx.clone();
    let sched_handle = tokio::spawn(async move { scheduler.run_loop(sched_rx).await });

    info!(
        version = env!("CARGO_PKG_VERSION"),
        interval_secs = update_interval_secs,
        "RSSift started"
    );
    bot_app.run_polling(shutdown_rx).await;
    if tokio::time::timeout(Duration::from_secs(8), sched_handle).await.is_err() {
        warn!("scheduler shutdown timed out after 8s");
    }
    info!("RSSift stopped cleanly");
    Ok(())
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("register SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

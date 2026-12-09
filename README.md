# RSSift

轻量级 RSS 监控与 Telegram 推送机器人，支持 `amd64` 与 `arm64` 架构，全部管理在 Telegram 内完成。

## 部署

### Docker Compose

保存以下内容为 `compose.yaml`，按需修改环境变量后执行 `docker compose up -d`。

```yaml
services:
  rssift:
    image: vitoegg/rssift:latest
    container_name: rssift
    restart: unless-stopped
    volumes:
      - ./data:/app/data
    environment:
      TELEGRAM_BOT_TOKEN: "your_bot_token"
      ALLOWED_USER_IDS: "123456789"
      # UPDATE_INTERVAL: "180"
      # HTTPS_PROXY: "http://127.0.0.1:7890"
      # RUST_LOG: "info"
```

### 二进制与 systemd

从 [Releases](https://github.com/vitoegg/RSSift/releases) 下载对应架构静态文件至 `/usr/local/bin/rssift` 并赋予可执行权限，创建 `/opt/rssift/data` 目录与 `/opt/rssift/rssift.env`。

```ini
TELEGRAM_BOT_TOKEN=your_bot_token
ALLOWED_USER_IDS=123456789
```

保存以下内容为 `/etc/systemd/system/rssift.service` 后执行 `systemctl enable --now rssift`。

```ini
[Unit]
Description=RSSift RSS Monitor and Telegram Bot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/rssift
Environment=DATA_DIR=/opt/rssift/data
EnvironmentFile=/opt/rssift/rssift.env
ExecStart=/usr/local/bin/rssift
Restart=on-failure
RestartSec=5
MemoryMax=64M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/opt/rssift/data

[Install]
WantedBy=multi-user.target
```

## 环境变量

| 变量 | 必填 | 默认值 | 说明 |
| :--- | :---: | :--- | :--- |
| `TELEGRAM_BOT_TOKEN` | 是 | 无 | `@BotFather` 获取的 Bot Token |
| `ALLOWED_USER_IDS` | 是 | 无 | 允许操作的用户 ID，多个用英文逗号分隔 |
| `UPDATE_INTERVAL` | 否 | `180` | 抓取间隔（秒），范围 15 至 604800 |
| `DATA_DIR` | 否 | `/app/data` | SQLite 数据目录，仅二进制部署按需修改 |
| `HTTP_PROXY`、`HTTPS_PROXY` | 否 | 无 | HTTP 代理地址，例如 `http://127.0.0.1:7890` |
| `RUST_LOG` | 否 | `info` | 日志级别，可选 `error`、`warn`、`info`、`debug` |

## 使用与规则

发送 `/start` 打开管理面板，直接发 RSS 地址即可订阅，进入订阅源后点击按钮或发消息管理规则。

单用户上限 30 个订阅，单源上限 30 条独立规则，默认忽略大小写并同时匹配标题与正文，命中任意一条即推送。

| 示例 | 效果 |
| :--- | :--- |
| `apple` | 关键词匹配 |
| `+apple\|orange+sale-ad` | 包含 `apple` 或 `orange`，且包含 `sale`，且排除 `ad`（兼容全角 `＋`、`－`、`｜`） |
| `-ad\|promo` | 排除包含 `ad` 或 `promo` 的内容，其余全部推送 |
| `^(?=.*(apple\|orange))(?=.*sale)(?!.*ad)` | 标准正则表达式，支持前瞻排除 |
| `.*` | 推送全部新条目 |

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).

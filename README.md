# AutoAuth · sub2api 自动上号器

[English](README_EN.md)

面向 [sub2api](https://github.com/Wei-Shaw/sub2api) 的账号管理工作台：批量导入 OpenAI OAuth 账号、监控 401 掉线、自动重新授权回写。

## 为什么做这个

sub2api 里的 OpenAI OAuth 账号经常会遇到 `401 Token revoked / session has ended`——access token 过期可以由 sub2api 自带的刷新服务续期，但**整段 session 被 OpenAI 作废时，只能重新走一遍浏览器 OAuth 授权**。手动重新授权每个号很烦，这个工具把这件事自动化了：

- 保存账号的 邮箱 + 密码 + 2FA 种子（TOTP）
- 检测到 401 授权类故障后，用真实浏览器自动完成 OpenAI 登录 → 拿到新 token → 写回 sub2api 数据库 → 账号恢复调度

## 功能

- **初始化向导**：首次启动两步完成配置——连接 sub2api（支持自动发现本机 Docker 里的 Postgres）、配置上号代理
- **智能识别导入**：粘贴号商发的账号串，每行一个，自动拆分邮箱/密码/2FA。支持 `----`、`|`、制表符、分号、逗号等分隔，字段顺序不限
- **多格式导入**：除 OAuth 凭证外，也支持 sub2api.json、cpa.json 直接导入
- **分组管理**：读取 sub2api 分组，账号按组归类展示，导入时可选择目标分组
- **401 监控**：每 60 秒扫描数据库状态 + sub2api 日志中的 `account_disabled_auth_error`，命中且凭证库有该账号时自动重新授权（10 分钟冷却防重复）
- **代理工具**：支持 `ip:port`、`ip:port:user:pass`、`user:pass@ip:port`、`socks5://…` 等写法；内置延迟测试和 IP 纯度检测
- **任务日志**：每次授权的每一步（填邮箱 → 填密码 → 2FA → 换 token）都有实时日志

## 工作原理

```
┌─────────────┐   读写 Postgres   ┌──────────────┐
│  AutoAuth    │ ───────────────▶ │  sub2api DB  │
│  (FastAPI)   │                  │  (accounts)  │
└──────┬───────┘                  └──────────────┘
       │ 401 监控（DB 状态 + sub2api 日志）
       ▼
┌─────────────┐   完整版 Chromium 走代理   ┌──────────────┐
│ OAuth 流程   │ ───────────────────────▶ │ auth.openai.com │
│ (Playwright) │ ◀─────────────────────── │  OAuth + 2FA    │
└─────────────┘   access/refresh token    └──────────────┘
```

### 关键：必须用完整版 Chromium

Cloudflare 会按客户端指纹拦截：Playwright 默认的 `headless_shell` 在提交邮箱的 POST 上会被 403，而**完整版 Chromium 可以正常通过**。本工具固定使用完整版（`channel="chromium"`），这也是 `install.sh` 里安装完整浏览器而不是 headless shell 的原因。

### 上号成功的判定准则

1. **IP 纯度只是参考项**。住宅 IP 最稳；机房 IP 会被 Cloudflare 按信誉在登录 POST 时拦截。完整浏览器指纹能缓解一部分，但不保证所有机房 IP 都能过。
2. **IP 一致性**。授权出口尽量与账号日常调用出口一致；多账号不要共用同一个住宅 IP 上号。
3. **2FA 只支持 TOTP 种子**（base32 字符串）。短信、邮箱验证码、推送确认无法自动化。
4. **以实际上号结果为准**。延迟和纯度检测都只是前置参考，最终看真实 OAuth 授权是否成功。

## 快速开始

环境：Linux（Debian/Ubuntu 最佳），Python 3.10+，与 sub2api 同机部署可自动发现数据库。

```bash
git clone <your-repo-url> sub2api-autoauth
cd sub2api-autoauth
bash install.sh
./.venv/bin/python app.py
```

打开 `http://127.0.0.1:8788`。首次启动会生成 API token 并打印在日志里（也保存在 `data/config.json` 的 `api_token` 字段），在门禁页输入后进入初始化向导，两步完成配置。

```bash
# 查看 token
grep api_token data/config.json
```

### systemd 常驻

```bash
sudo cp deploy/autoauth-web.service /etc/systemd/system/
# 编辑其中的 WorkingDirectory / ExecStart 路径
sudo systemctl enable --now autoauth-web
```

### 代理是 VLESS / Hysteria2 / Trojan？

工作台只认 http/socks5 代理。用 [mihomo](https://github.com/MetaCubeX/mihomo) 在本机把协议落地成 `127.0.0.1:17890`，模板见 `deploy/mihomo.example.yaml`。

## 导入格式

**智能识别**（推荐）：直接粘贴，每行一个账号，例如：

```text
user@example.com----YourPassword----JBSWY3DPEHPK3PXP
user2@example.com|AnotherPassword|JBSWY3DPEHPK3PXQ
```

**OAuth JSON**：

```json
[{"email": "user@example.com", "password": "xxx", "2fa": "JBSWY3DPEHPK3PXP"}]
```

**sub2api.json / cpa.json**：在导入页粘贴或拖入文件，按邮箱去重更新。

## 安全说明

- **所有 `/api/*` 接口都需要 `X-AutoAuth-Token`**。token 在首次启动时自动生成，打印一次到日志，并保存在 `data/config.json`（权限 600）。前端门禁页输入后会存在浏览器 localStorage
- 默认只监听 `127.0.0.1`。公网暴露时务必用 TLS + 反向代理认证（示例 `deploy/nginx.example.conf`），反向代理认证是应用内 token 之外的补充，不是替代
- `data/` 目录权限 700，运行时文件（config.json / vault.json / tasks.json / state.json）写入即 600，且已被 `.gitignore` 排除
- 凭证库按邮箱匹配，401 监控只会自动重授权凭证库里有的账号
- 建议用独立用户运行（见 `deploy/autoauth-web.service` 的加固示例）

## 配置项（环境变量）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `AUTOAUTH_PORT` | `8788` | 监听端口（绑定 127.0.0.1） |
| `AUTOAUTH_DATA` | `./data` | 数据目录 |
| `AUTOAUTH_PROXY` | 空 | 上号代理（向导/设置页配置后存 config.json，优先于环境变量） |
| `SUB2API_LOG` | `/srv/sub2api/data/logs/sub2api.log` | sub2api 日志路径（日志监控信号） |
| `AUTOAUTH_MONITOR_INTERVAL` | `60` | 监控间隔（秒） |
| `AUTOAUTH_REAUTH_COOLDOWN` | `600` | 同一账号重授权冷却（秒） |

## 免责声明

本工具仅用于管理你拥有或获授权的账号。自动化登录可能违反 OpenAI 服务条款，使用风险自担。请勿用于批量注册、倒卖账号等用途。

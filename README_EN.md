# AutoAuth · Automated Account Onboarding for sub2api

[中文](README.md)

An account management workbench for [sub2api](https://github.com/Wei-Shaw/sub2api): batch-import OpenAI OAuth accounts, watch for 401 auth failures, and automatically re-authorize them back into the pool.

## Why

OpenAI OAuth accounts in sub2api occasionally die with `401 Token revoked / session has ended`. Expired access tokens are handled by sub2api's built-in refresh service, but **when OpenAI invalidates the whole session, the only fix is a full browser OAuth flow again**. Doing that by hand for every account is tedious. This tool automates it:

- Store email + password + TOTP seed per account
- On an auth-related 401, drive a real browser through the OpenAI login → grab fresh tokens → write them back into sub2api's database → account goes back into rotation

## Features

- **Setup wizard**: two steps on first run — connect to sub2api (auto-discovers the Postgres container in local Docker), configure the onboarding proxy
- **Smart paste import**: paste vendor account strings, one per line; email / password / 2FA are detected automatically. Handles `----`, `|`, tabs, semicolons, commas, in any field order
- **Multiple formats**: OAuth credentials, sub2api.json, and cpa.json
- **Group awareness**: reads sub2api groups, groups the account list accordingly, and lets you pick target groups on import
- **401 monitor**: scans DB state plus sub2api's log for `account_disabled_auth_error` every 60s; re-authorizes matching accounts that exist in the vault (10-minute cooldown)
- **Proxy tooling**: accepts `ip:port`, `ip:port:user:pass`, `user:pass@ip:port`, `socks5://…`; built-in latency test and IP purity check
- **Task logs**: every auth run logs each step live (email → password → 2FA → token exchange)

## How it works

```
┌─────────────┐   read/write Postgres   ┌──────────────┐
│  AutoAuth    │ ──────────────────────▶ │  sub2api DB  │
│  (FastAPI)   │                         │  (accounts)  │
└──────┬───────┘                         └──────────────┘
       │ 401 watch (DB state + sub2api log)
       ▼
┌─────────────┐   full Chromium via proxy ┌──────────────┐
│ OAuth flow   │ ────────────────────────▶ │ auth.openai.com │
│ (Playwright) │ ◀──────────────────────── │  OAuth + 2FA    │
└─────────────┘   access/refresh tokens   └──────────────┘
```

### Why full Chromium is mandatory

Cloudflare fingerprints the client: Playwright's default `headless_shell` gets a 403 on the email-submission POST, while the **full Chromium build passes**. This tool pins `channel="chromium"` — that's why the installer pulls the full browser.

### Success criteria for onboarding

1. **IP purity is only a reference.** Residential IPs are the safest; datacenter IPs get challenged by Cloudflare on the login POST. A full browser fingerprint mitigates some of it, but not all.
2. **IP consistency.** The auth egress IP should match the account's everyday traffic IP; never onboard multiple accounts through the same residential IP.
3. **TOTP-only 2FA** (base32 seed). SMS, email codes, and push confirmations cannot be automated.
4. **The real auth run is the source of truth.** Latency and purity tests are pre-flight checks; the actual OAuth attempt decides.

## Quick start

Requirements: Linux (Debian/Ubuntu recommended), Python 3.10+. Deploy on the same host as sub2api for zero-config DB discovery.

```bash
git clone <your-repo-url> sub2api-autoauth
cd sub2api-autoauth
bash install.sh
./.venv/bin/python app.py
```

Open `http://127.0.0.1:8788`. On first start an API token is generated and printed to the log (also stored as `api_token` in `data/config.json`). Enter it at the token gate, then finish the two-step wizard.

```bash
# find the token
grep api_token data/config.json
```

### systemd

```bash
sudo cp deploy/autoauth-web.service /etc/systemd/system/
# adjust WorkingDirectory / ExecStart paths
sudo systemctl enable --now autoauth-web
```

### Proxy is VLESS / Hysteria2 / Trojan?

The workbench only speaks http/socks5. Terminate the protocol locally with [mihomo](https://github.com/MetaCubeX/mihomo) on `127.0.0.1:17890` — see `deploy/mihomo.example.yaml`.

## Import formats

**Smart paste** (recommended) — one account per line:

```text
user@example.com----YourPassword----JBSWY3DPEHPK3PXP
user2@example.com|AnotherPassword|JBSWY3DPEHPK3PXQ
```

**OAuth JSON**:

```json
[{"email": "user@example.com", "password": "xxx", "2fa": "JBSWY3DPEHPK3PXP"}]
```

**sub2api.json / cpa.json**: paste or drop the file on the import page; accounts are upserted by email.

## Security notes

- **Every `/api/*` route requires `X-AutoAuth-Token`.** The token is generated on first start, printed to the log once, and stored in `data/config.json` (mode 600). The frontend keeps it in localStorage after you enter it at the token gate
- Listens on `127.0.0.1` by default. When exposing it publicly, use TLS + reverse-proxy auth (see `deploy/nginx.example.conf`) as a supplement to the in-app token, not a replacement
- The `data/` directory is mode 700; runtime files (config.json / vault.json / tasks.json / state.json) are written with mode 600 and are git-ignored
- The 401 monitor only re-authorizes accounts whose email exists in the vault
- Run as a dedicated user (hardening example in `deploy/autoauth-web.service`)

## Configuration (environment variables)

| Variable | Default | Description |
|---|---|---|
| `AUTOAUTH_PORT` | `8788` | Listen port (bound to 127.0.0.1) |
| `AUTOAUTH_DATA` | `./data` | Data directory |
| `AUTOAUTH_PROXY` | empty | Onboarding proxy (wizard/settings value in config.json takes precedence) |
| `SUB2API_LOG` | `/srv/sub2api/data/logs/sub2api.log` | sub2api log path (log-based 401 signal) |
| `AUTOAUTH_MONITOR_INTERVAL` | `60` | Monitor interval (seconds) |
| `AUTOAUTH_REAUTH_COOLDOWN` | `600` | Per-account re-auth cooldown (seconds) |

## Disclaimer

This tool is for managing accounts you own or are authorized to manage. Automating logins may violate OpenAI's Terms of Service — use at your own risk. Do not use it for mass registration or account resale.

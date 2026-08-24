"""OpenAI OAuth browser flow (full Chromium, proxy-friendly).

Verified on the Japan relay through the Japan-Hysteria2 exit:
headless_shell gets 403 from Cloudflare on POST, full chromium passes.
"""

import asyncio
import base64
import hashlib
import secrets
import time
from urllib.parse import parse_qs, urlparse

import pyotp
from playwright.async_api import async_playwright

CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
REDIRECT_URI = "http://localhost:1455/auth/callback"
TOKEN_URL = "https://auth.openai.com/oauth/token"
AUTH_URL = (
    "https://auth.openai.com/oauth/authorize"
    f"?client_id={CLIENT_ID}"
    "&code_challenge={challenge}&code_challenge_method=S256"
    "&codex_cli_simplified_flow=true"
    "&id_token_add_organizations=true"
    "&redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback"
    "&response_type=code"
    "&scope=openid+profile+email+offline_access"
    "&state={state}"
)


def _pkce_pair():
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


async def _solve_turnstile(page):
    for sel in ('iframe[src*="challenges"]', 'iframe[src*="turnstile"]', 'div[role="checkbox"]'):
        try:
            loc = page.locator(sel).first
            if await loc.count() > 0 and await loc.is_visible():
                box = await loc.bounding_box()
                if box and box.get("width", 0) > 0:
                    await page.mouse.click(box["x"] + min(28, box["width"] / 2), box["y"] + box["height"] / 2)
                    await asyncio.sleep(0.6)
                    return True
        except Exception:
            pass
    return False


async def _fill(page, selector, value):
    loc = page.locator(selector).first
    await loc.wait_for(state="visible", timeout=20000)
    await loc.click(click_count=3)
    await loc.fill("")
    await loc.type(value, delay=55)
    await asyncio.sleep(0.3)


async def run_oauth(email, password, totp_secret, proxy="", headless=True, log=print):
    verifier, challenge = _pkce_pair()
    state = secrets.token_hex(16)
    auth_url = AUTH_URL.format(challenge=challenge, state=state)

    launch_args = {
        "headless": headless,
        "channel": "chromium",
        "args": ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage",
                 "--disable-blink-features=AutomationControlled"],
    }
    if proxy:
        launch_args["proxy"] = {"server": proxy, "bypass": "localhost;127.0.0.1"}

    async with async_playwright() as p:
        browser = await p.chromium.launch(**launch_args)
        ctx = await browser.new_context(
            user_agent=("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"),
            viewport={"width": 1280, "height": 800},
            locale="en-US",
        )
        await ctx.add_init_script(
            "Object.defineProperty(navigator,'webdriver',{get:()=>undefined});"
            "window.chrome={runtime:{}};"
        )
        page = await ctx.new_page()
        captured = {"code": None}

        def on_request(req):
            if "localhost:1455/auth/callback" in req.url and "code=" in req.url:
                captured["code"] = parse_qs(urlparse(req.url).query).get("code", [None])[0]

        page.on("request", on_request)
        try:
            log("打开授权页")
            await page.goto(auth_url, wait_until="domcontentloaded", timeout=45000)
            await asyncio.sleep(2.5)
            await _solve_turnstile(page)

            log("填写邮箱")
            await _fill(page, 'input[type="email"], input[name="username"], input#username, input[name="email"]', email)
            await _solve_turnstile(page)
            btn = page.locator('button[type="submit"], button[name="action"][value="default"]').first
            if await btn.is_visible():
                await btn.click()
            else:
                await page.keyboard.press("Enter")
            await asyncio.sleep(2.5)

            log("填写密码")
            pass_sel = 'input[type="password"], input[name="password"], input#password'
            for _ in range(25):
                if await page.locator(pass_sel).first.is_visible():
                    break
                await _solve_turnstile(page)
                await asyncio.sleep(1)
            await _fill(page, pass_sel, password)
            await _solve_turnstile(page)
            btn = page.locator('button[type="submit"], button[name="action"][value="default"]').first
            if await btn.is_visible():
                await btn.click()
            else:
                await page.keyboard.press("Enter")
            await asyncio.sleep(2.5)

            log("填写 2FA")
            otp_sel = ('input[name="code"], input#code, input[inputmode="numeric"], '
                       'input[autocomplete="one-time-code"], input[name="mfa_code"]')
            for _ in range(25):
                if await page.locator(otp_sel).first.is_visible():
                    break
                if await page.locator('text="Choose a workspace"').count() > 0:
                    ws = page.locator('div[role="button"], button').first
                    if await ws.is_visible():
                        await ws.click()
                        await asyncio.sleep(1)
                await _solve_turnstile(page)
                await asyncio.sleep(1)

            otp_input = page.locator(otp_sel).first
            if await otp_input.is_visible():
                code = pyotp.TOTP(totp_secret.replace(" ", "")).now()
                log("已生成 TOTP 并提交")
                await otp_input.fill(code)
                await asyncio.sleep(0.3)
                await page.keyboard.press("Enter")
                await asyncio.sleep(1.5)
                btn = page.locator('button[type="submit"], button:has-text("Continue"), button:has-text("Verify")').first
                if await btn.is_visible():
                    await btn.click()
                await asyncio.sleep(2)

            log("确认授权")
            for _ in range(15):
                consent = page.locator(
                    'button:has-text("Authorize"), button:has-text("Allow"), '
                    'button:has-text("Accept"), button[name="action"][value="accept"]'
                ).first
                if await consent.is_visible():
                    await consent.click()
                    break
                await _solve_turnstile(page)
                await asyncio.sleep(1)

            log("等待回调")
            code = None
            for _ in range(90):
                code = captured["code"]
                if code:
                    break
                url = page.url
                if "localhost:1455/auth/callback" in url and "code=" in url:
                    code = parse_qs(urlparse(url).query).get("code", [None])[0]
                    break
                await asyncio.sleep(1)
            if not code:
                body = (await page.text_content("body") or "")[:300]
                raise RuntimeError(f"未拿到回调 code，页面片段: {body}")

            log("换取 token")
            import httpx
            httpx_kwargs = {}
            if proxy:
                httpx_kwargs["proxy"] = proxy
            async with httpx.AsyncClient(timeout=30, **httpx_kwargs) as client:
                resp = await client.post(TOKEN_URL, json={
                    "client_id": CLIENT_ID,
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": REDIRECT_URI,
                    "code_verifier": verifier,
                })
                if resp.status_code != 200:
                    raise RuntimeError(f"token 交换失败 {resp.status_code}: {resp.text[:200]}")
                data = resp.json()

            return {
                "access_token": data["access_token"],
                "refresh_token": data.get("refresh_token", ""),
                "id_token": data.get("id_token", ""),
                "expires_in": data.get("expires_in", 3600),
                "expires_at": int(time.time()) + data.get("expires_in", 3600),
            }
        finally:
            await ctx.close()
            await browser.close()

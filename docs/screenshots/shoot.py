"""Screenshot driver for the live ShieldNet dashboard (Playwright).

Usage: /tmp/shot-venv/bin/python shoot.py <shieldnet_refresh cookie value>
Signs in by planting the backend refresh cookie, then captures the views
used in the README. Requires playwright + chromium (see README section).
"""
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

OUT = Path(__file__).resolve().parent
COOKIE = sys.argv[1]

from playwright.sync_api import sync_playwright

APP = "https://shieldnet-web.vercel.app/"
BACKEND_DOMAIN = "shieldnet-backend-7o2m.onrender.com"


def click_nav(page, label):
    page.locator("button.nav-item", has_text=label).click()
    page.wait_for_timeout(2000)


with sync_playwright() as p:
    # Egress goes through an authenticated HTTP proxy, and Chrome cannot do
    # preemptive proxy auth for CONNECT tunnels. A tiny local relay
    # (/tmp/relay-proxy.py, 127.0.0.1:18080) adds the auth and splices the
    # tunnel; point Chrome at the relay instead.
    proxy = {"server": "http://127.0.0.1:18080"}
    browser = p.chromium.launch(
        headless=True,
        executable_path="/home/hatch/workspace/chrome-for-testing/chrome-linux64/chrome",
        args=["--no-sandbox", "--ignore-certificate-errors"],
        proxy=proxy,
    )
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()

    # 1. Auth page (no session yet)
    page.goto(APP)
    page.wait_for_timeout(3000)
    page.screenshot(path=str(OUT / "auth-signin.png"))

    # 2. Plant the refresh cookie for the backend origin, reload -> dashboard
    ctx.add_cookies([{
        "name": "shieldnet_refresh", "value": COOKIE,
        "domain": BACKEND_DOMAIN, "path": "/auth",
        "secure": True, "httpOnly": True, "sameSite": "None",
    }])
    page.goto(APP)
    page.wait_for_timeout(6000)
    page.screenshot(path=str(OUT / "overview.png"))

    # 3. Live Monitoring (populated by the /analyze calls made beforehand)
    click_nav(page, "Live Monitoring")
    page.screenshot(path=str(OUT / "live-monitoring.png"))

    # 4. Threat Detection (models + attack battery table)
    click_nav(page, "Threat Detection")
    page.screenshot(path=str(OUT / "threat-detection.png"))

    # 5. Website Scanner — click the SQLi sample chip, then Scan
    click_nav(page, "Website Scanner")
    page.locator(".scan-samples button", has_text="UNION").click()
    page.wait_for_timeout(800)
    page.locator("button.scan-btn").click()
    page.wait_for_timeout(4000)
    page.screenshot(path=str(OUT / "scanner-sqli.png"))

    browser.close()
print("done")

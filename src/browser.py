"""Playwright browser lifecycle, optional form login and start-page navigation."""

from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from pathlib import Path

from playwright.async_api import async_playwright

from .util import now_iso


class BrowserSession:
    def __init__(self, *, config, log):
        self.config = config
        self.log = log
        self.playwright = None
        self.browser = None
        self.context = None
        self.page = None
        self.secrets: list[str] = []
        self.notes: list[str] = []
        self.login_state = "not_attempted"

    async def start(self):
        self.playwright = await async_playwright().start()
        launch_options = {"headless": self.config.target.headless}
        self.browser = await self.playwright.chromium.launch(**launch_options)
        context_options = {
            "viewport": {
                "width": self.config.target.viewport_width,
                "height": self.config.target.viewport_height,
            },
            "locale": self.config.target.locale,
            "ignore_https_errors": self.config.target.ignore_https_errors,
            "service_workers": "block" if self.config.capture.service_worker_mode == "block" else "allow",
        }
        if self.config.target.user_agent:
            context_options["user_agent"] = self.config.target.user_agent
        if self.config.target.storage_state_path:
            state_path = Path(self.config.target.storage_state_path)
            if not state_path.exists():
                raise ValueError(f"storage_state_path 不存在：{state_path}")
            context_options["storage_state"] = str(state_path)
            self.notes.append(f"loaded storage state from {state_path.name}")
            self.login_state = "storage_state"
        self.context = await self.browser.new_context(**context_options)
        self.context.set_default_timeout(self.config.exploration.action_timeout_ms)
        return self

    async def open_start_page(self) -> "Page":
        self.page = await self.context.new_page()
        await self.page.goto(
            self.config.target.start_url,
            wait_until="domcontentloaded",
            timeout=self.config.exploration.action_timeout_ms * 2,
        )
        await self._settle_page()
        return self.page

    async def login(self):
        auth = self.config.auth
        if not auth.login_url:
            return
        username = os.environ.get(auth.username_env, "")
        password = os.environ.get(auth.password_env, "")
        self.secrets.extend([value for value in (username, password) if value])
        if not username or not password:
            self.login_state = "blocked_missing_credentials"
            self.notes.append(
                f"login configured but {auth.username_env}/{auth.password_env} are empty"
            )
            return
        page = self.page or await self.context.new_page()
        self.page = page
        await page.goto(auth.login_url, wait_until="domcontentloaded",
                        timeout=auth.timeout_ms)
        try:
            await page.locator(auth.username_selector).first.fill(username, timeout=auth.timeout_ms)
            await page.locator(auth.password_selector).first.fill(password, timeout=auth.timeout_ms)
            await page.locator(auth.submit_selector).first.click(timeout=auth.timeout_ms)
            try:
                await page.wait_for_load_state("networkidle", timeout=auth.timeout_ms)
            except Exception:
                await page.wait_for_load_state("domcontentloaded", timeout=auth.timeout_ms)
            if auth.success_url_contains:
                await page.wait_for_url(f"**{auth.success_url_contains}**", timeout=auth.timeout_ms)
            self.login_state = "submitted"
            self.notes.append("login form submitted")
        except Exception as error:
            self.login_state = "failed"
            self.notes.append(f"login failed: {str(error)[:300]}")
        await self._settle_page()

    async def _settle_page(self):
        try:
            await self.page.wait_for_load_state("networkidle", timeout=4000)
        except Exception:
            pass
        await asyncio.sleep(0.3)

    async def open_login_detected(self) -> bool:
        if not self.page:
            return False
        try:
            return await self.page.locator('input[type="password"]').count() > 0
        except Exception:
            return False

    async def close(self):
        try:
            if self.context:
                await self.context.close()
        except Exception:
            pass
        try:
            if self.browser:
                await self.browser.close()
        except Exception:
            pass
        try:
            if self.playwright:
                await self.playwright.stop()
        except Exception:
            pass
        self.context = None
        self.browser = None
        self.playwright = None

    def summary(self) -> dict:
        return {
            "login_state": self.login_state,
            "storage_state_loaded": bool(self.config.target.storage_state_path),
            "headless": self.config.target.headless,
            "service_worker_mode": self.config.capture.service_worker_mode,
            "notes": self.notes,
        }


@asynccontextmanager
async def browser_session(config, log):
    session = BrowserSession(config=config, log=log)
    try:
        await session.start()
        yield session
    finally:
        await session.close()

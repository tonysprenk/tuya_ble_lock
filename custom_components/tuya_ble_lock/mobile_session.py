"""Share a persistent Tuya app identity and session across background callers."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time

from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .tuya_cloud import TuyaMobileAPIAsync

_LOGGER = logging.getLogger(__name__)
_CACHE_KEY = "tuya_ble_lock_mobile_sessions"
LOGIN_RETRY_SECONDS = 300
_SESSION_ERRORS = {"USER_SESSION_INVALID", "USER_SESSION_LOSS"}
_READ_ACTIONS = {
    "tuya.m.location.list",
    "tuya.m.my.group.device.list",
    "tuya.m.device.dp.get",
    "m.thing.device.auth.key.get",
}


class MobileSession(TuyaMobileAPIAsync):
    """Keep credentials in memory and persist only the app session privately."""

    def __init__(self, session, region, account_id, store):
        super().__init__(session, region=region, device_id=account_id)
        self._store = store
        self._auth_lock = asyncio.Lock()
        self._loaded = False
        self._credentials = None
        self._next_login_at = 0.0

    async def _save(self):
        await self._store.async_save({
            "device_id": self.device_id,
            "sid": self.sid,
            "uid": self.uid,
            "ecode": self.ecode,
        })

    async def async_ensure_login(self, credentials=None):
        async with self._auth_lock:
            if not self._loaded:
                saved = await self._store.async_load()
                if isinstance(saved, dict):
                    for name in ("device_id", "sid", "uid", "ecode"):
                        value = saved.get(name)
                        if isinstance(value, str) and value:
                            setattr(self, name, value)
                self._loaded = True
            if credentials is not None:
                if self._credentials is not None and self._credentials != credentials:
                    self.sid = self.uid = self.ecode = ""
                    self._next_login_at = 0.0
                    await self._save()
                self._credentials = credentials
            if self.sid:
                return
            if time.monotonic() < self._next_login_at:
                raise RuntimeError("Tuya mobile login is cooling down after a recent attempt")
            self._next_login_at = time.monotonic() + LOGIN_RETRY_SECONDS
            _LOGGER.info("Authenticating Tuya mobile session; subsequent requests reuse it")
            result = await super().async_login(*self._credentials)
            if not result.get("success") or not self.sid:
                self.sid = self.uid = self.ecode = ""
                raise RuntimeError("Tuya mobile login failed; automatic retries are rate limited")
            await self._save()

    async def _invalidate(self, rejected_sid):
        async with self._auth_lock:
            # Another caller may already have renewed this rejected session.
            if self.sid == rejected_sid:
                self.sid = self.uid = self.ecode = ""
                await self._save()

    async def _call(self, action, version="1.0", post_data=None,
                    country_code="", extra_params=None):
        rejected_sid = self.sid
        result = await super()._call(action, version, post_data, country_code, extra_params)
        if (not rejected_sid or result.get("success")
                or result.get("errorCode") not in _SESSION_ERRORS):
            return result
        await self._invalidate(rejected_sid)
        if action not in _READ_ACTIONS:
            # Never replay a lock command, even after an authentication rejection.
            return result
        await self.async_ensure_login()
        retry_sid = self.sid
        result = await super()._call(action, version, post_data, country_code, extra_params)
        if not result.get("success") and result.get("errorCode") in _SESSION_ERRORS:
            await self._invalidate(retry_sid)
        return result


async def async_get_mobile_client(hass, email, password, country_code, region):
    """One client per HA instance/account; use HA Store rather than internal files."""
    from homeassistant.helpers.storage import Store

    email = email.strip().lower()
    country_code = str(country_code)
    account_id = hashlib.sha256(json.dumps(
        ["tuya_ble_lock", region, country_code, email], separators=(",", ":")
    ).encode()).hexdigest()
    clients = hass.data.setdefault(_CACHE_KEY, {})
    if account_id not in clients:
        clients[account_id] = MobileSession(
            async_get_clientsession(hass), region, account_id,
            Store(hass, 1, f"tuya_ble_lock.mobile_session.{account_id}", private=True),
        )
    client = clients[account_id]
    await client.async_ensure_login((country_code, email, password))
    return client

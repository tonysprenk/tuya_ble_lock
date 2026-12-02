from __future__ import annotations

import asyncio
import copy
import importlib
import sys
import types
import unittest
from unittest.mock import patch

from test_tuya_cloud import install_tuya_cloud_stubs

LOGIN = "thing.m.user.email.password.login"
READ = "tuya.m.device.dp.get"
WRITE = "tuya.m.device.dp.publish"
EXPIRED = {"success": False, "errorCode": "USER_SESSION_INVALID"}


class MemoryStore:
    values = {}
    def __init__(self, hass, version, key, *, private):
        assert private is True
        self.key = key
    async def async_load(self):
        return copy.deepcopy(self.values.get(self.key))
    async def async_save(self, value):
        self.values[self.key] = copy.deepcopy(value)


class FakeResponse:
    def __init__(self, value):
        self.value = value
    async def __aenter__(self):
        await asyncio.sleep(0)
        if isinstance(self.value, Exception):
            raise self.value
        return self
    async def __aexit__(self, *args):
        pass
    def raise_for_status(self):
        pass
    async def json(self, **kwargs):
        return self.value


class FakeSession:
    def __init__(self):
        self.calls = []
        self.responses = {}
    def get(self, url, *, params, headers):
        self.calls.append(dict(params))
        action = params["a"]
        queued = self.responses.get(action, [])
        if queued:
            return FakeResponse(queued.pop(0))
        result = {"sid": f"session-{self.login_count}", "uid": "user-1"} if action == LOGIN else {}
        return FakeResponse({"success": True, "result": result})
    @property
    def login_count(self):
        return sum(call["a"] == LOGIN for call in self.calls)


class MobileSessionTest(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        install_tuya_cloud_stubs()
        sys.modules.pop("custom_components.tuya_ble_lock.tuya_cloud", None)
        sys.modules.pop("custom_components.tuya_ble_lock.mobile_session", None)
        cls.module = importlib.import_module("custom_components.tuya_ble_lock.mobile_session")

    def setUp(self):
        MemoryStore.values = {}
        storage = types.ModuleType("homeassistant.helpers.storage")
        storage.Store = MemoryStore
        self.patch_storage = patch.dict(sys.modules, {"homeassistant.helpers.storage": storage})
        self.patch_storage.start()
        self.addCleanup(self.patch_storage.stop)
        self.http = FakeSession()
        self.patch_http = patch.object(self.module, "async_get_clientsession", return_value=self.http)
        self.patch_http.start()
        self.addCleanup(self.patch_http.stop)
        self.hass = types.SimpleNamespace(data={})

    async def client(self, *, hass=None, email="user@example.com", password="secret", region="eu"):
        return await self.module.async_get_mobile_client(hass or self.hass, email, password, "31", region)

    async def test_polls_and_inventory_share_one_login_and_identity(self):
        first = await self.client()
        for _ in range(3):
            client = await self.client()
            await client.async_get_home_list()
            await client.async_list_devices("home-1")
            await client.async_get_device_dps("home-1", "lock-1")
            self.assertIs(client, first)
        self.assertEqual(self.http.login_count, 1)
        self.assertEqual(len({call["deviceId"] for call in self.http.calls}), 1)
        self.assertTrue(all(call.get("sid") == first.sid for call in self.http.calls[1:]))
        self.assertEqual(self.http.calls[-1]["gid"], "home-1")

    async def test_restart_reuses_private_saved_session_without_password_storage(self):
        first = await self.client()
        restarted = await self.client(hass=types.SimpleNamespace(data={}))
        self.assertEqual(restarted.sid, first.sid)
        self.assertEqual(restarted.device_id, first.device_id)
        self.assertEqual(self.http.login_count, 1)
        saved = next(iter(MemoryStore.values.values()))
        self.assertEqual(set(saved), {"device_id", "sid", "uid", "ecode"})
        self.assertNotIn("secret", repr(saved))

    async def test_simultaneous_callers_login_once(self):
        clients = await asyncio.gather(*(self.client() for _ in range(8)))
        self.assertEqual(self.http.login_count, 1)
        self.assertTrue(all(client is clients[0] for client in clients))

    async def test_expired_session_read_reauthenticates_once(self):
        client = await self.client()
        client._next_login_at = 0
        self.http.responses[READ] = [EXPIRED]
        self.assertTrue((await client.async_get_device_dps("home", "lock"))["success"])
        self.assertEqual(self.http.login_count, 2)
        self.assertEqual(sum(call["a"] == READ for call in self.http.calls), 2)

    async def test_concurrent_expiry_does_not_invalidate_new_session(self):
        client = await self.client()
        client._next_login_at = 0
        self.http.responses[READ] = [EXPIRED, EXPIRED]
        results = await asyncio.gather(*(client.async_get_device_dps("home", "lock") for _ in range(2)))
        self.assertTrue(all(result["success"] for result in results))
        self.assertEqual(self.http.login_count, 2)

    async def test_lock_write_is_never_replayed_after_session_rejection(self):
        client = await self.client()
        client._next_login_at = 0
        self.http.responses[WRITE] = [EXPIRED]
        result = await client.async_publish_device_dps("lock", {"71": "test"})
        self.assertFalse(result["success"])
        self.assertEqual(sum(call["a"] == WRITE for call in self.http.calls), 1)
        self.assertEqual(self.http.login_count, 1)
        self.assertEqual(client.sid, "")
        self.assertEqual(next(iter(MemoryStore.values.values()))["sid"], "")

    async def test_network_failure_does_not_invalidate_or_relogin(self):
        client = await self.client()
        old_sid = client.sid
        self.http.responses[READ] = [OSError("DNS unavailable")]
        with self.assertRaises(OSError):
            await client.async_get_device_dps("home", "lock")
        await self.client()
        self.assertEqual(client.sid, old_sid)
        self.assertEqual(self.http.login_count, 1)

    async def test_non_session_error_does_not_relogin(self):
        client = await self.client()
        self.http.responses[READ] = [{"success": False, "errorCode": "PERMISSION_DENIED"}]
        self.assertFalse((await client.async_get_device_dps("home", "lock"))["success"])
        self.assertEqual(self.http.login_count, 1)
        self.assertTrue(client.sid)

    async def test_failed_login_has_cooldown(self):
        self.http.responses[LOGIN] = [{"success": False, "errorCode": "USER_PASSWD_WRONG"}]
        with self.assertRaises(RuntimeError):
            await self.client()
        with self.assertRaisesRegex(RuntimeError, "cooling down"):
            await self.client()
        self.assertEqual(self.http.login_count, 1)

    async def test_repeated_expiry_has_bounded_retry_and_cooldown(self):
        client = await self.client()
        client._next_login_at = 0
        self.http.responses[READ] = [EXPIRED, EXPIRED]
        self.assertFalse((await client.async_get_device_dps("home", "lock"))["success"])
        with self.assertRaisesRegex(RuntimeError, "cooling down"):
            await self.client()
        self.assertEqual(self.http.login_count, 2)

    async def test_accounts_and_regions_are_isolated(self):
        clients = [await self.client(), await self.client(email="other@example.com"),
                   await self.client(region="us")]
        self.assertEqual(len({client.device_id for client in clients}), 3)
        self.assertEqual(self.http.login_count, 3)

    async def test_changed_password_reauthenticates_with_same_device(self):
        first = await self.client()
        old_sid = first.sid
        second = await self.client(password="replacement")
        self.assertIs(first, second)
        self.assertNotEqual(second.sid, old_sid)
        self.assertEqual(self.http.login_count, 2)


if __name__ == "__main__":
    unittest.main()

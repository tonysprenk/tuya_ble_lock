from __future__ import annotations

import asyncio
import importlib
import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch


INTEGRATION_DIR = Path(__file__).resolve().parents[1] / "custom_components" / "tuya_ble_lock"


class FakeDataUpdateCoordinator:
    def __init__(self, hass, logger, *, name, update_interval):
        self.hass = hass
        self.logger = logger
        self.name = name
        self.update_interval = update_interval
        self.data = None

    def async_set_updated_data(self, data):
        self.data = data


class FakeUpdateFailed(Exception):
    pass


class FakeSession:
    def __init__(self):
        self.is_connected = True
        self.sent = []
        self.dp_callback = None

    def set_dp_report_callback(self, callback):
        self.dp_callback = callback

    async def async_send_dp_fire_and_forget(self, dp_id, dp_type, payload):
        self.sent.append((dp_id, dp_type, payload))

    async def async_disconnect(self):
        self.is_connected = False

    async def async_connect(self):
        self.is_connected = True
        return True


class FakeHass:
    def __init__(self):
        self.loop = asyncio.get_event_loop()

    def async_create_task(self, coro):
        return asyncio.create_task(coro)

    async def async_add_executor_job(self, target, *args):
        return target(*args)


class SlowExecutorHass(FakeHass):
    async def async_add_executor_job(self, target, *args):
        await asyncio.sleep(3600)


def install_coordinator_stubs() -> None:
    custom_components = sys.modules.get("custom_components") or types.ModuleType("custom_components")
    tuya_ble_lock = sys.modules.get("custom_components.tuya_ble_lock") or types.ModuleType(
        "custom_components.tuya_ble_lock"
    )
    tuya_ble_lock.__path__ = [str(INTEGRATION_DIR)]

    homeassistant = sys.modules.get("homeassistant") or types.ModuleType("homeassistant")

    core = types.ModuleType("homeassistant.core")
    core.HomeAssistant = object
    core.callback = lambda func: func

    config_entries = types.ModuleType("homeassistant.config_entries")
    config_entries.ConfigEntry = object

    helpers = sys.modules.get("homeassistant.helpers") or types.ModuleType("homeassistant.helpers")
    update_coordinator = types.ModuleType("homeassistant.helpers.update_coordinator")
    update_coordinator.DataUpdateCoordinator = FakeDataUpdateCoordinator
    update_coordinator.UpdateFailed = FakeUpdateFailed

    tuya_cloud = types.ModuleType("custom_components.tuya_ble_lock.tuya_cloud")

    async def async_fetch_cloud_lock_bundle(*args, **kwargs):
        raise AssertionError("test should not call the Tuya cloud")

    async def async_fetch_openapi_status_bundle(*args, **kwargs):
        raise AssertionError("test should not call the Tuya OpenAPI")

    async def async_operate_openapi_door(*args, **kwargs):
        raise AssertionError("test should not operate the Tuya lock")

    tuya_cloud.async_fetch_cloud_lock_bundle = async_fetch_cloud_lock_bundle
    tuya_cloud.async_fetch_openapi_status_bundle = async_fetch_openapi_status_bundle
    tuya_cloud.async_operate_openapi_door = async_operate_openapi_door

    sys.modules.update(
        {
            "custom_components": custom_components,
            "custom_components.tuya_ble_lock": tuya_ble_lock,
            "homeassistant": homeassistant,
            "homeassistant.core": core,
            "homeassistant.config_entries": config_entries,
            "homeassistant.helpers": helpers,
            "homeassistant.helpers.update_coordinator": update_coordinator,
            "custom_components.tuya_ble_lock.tuya_cloud": tuya_cloud,
        }
    )


class TuyaBLELockCoordinatorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        install_coordinator_stubs()
        sys.modules.pop("custom_components.tuya_ble_lock.coordinator", None)
        cls.coordinator_module = importlib.import_module("custom_components.tuya_ble_lock.coordinator")

    def make_coordinator(self):
        session = FakeSession()
        profile = {
            "status_sync_seconds": 2,
            "entities": {
                "lock": {
                    "unlock_dp": 71,
                    "check_code": "49945663",
                }
            }
        }
        entry = SimpleNamespace(
            title="TY",
            data={"virtual_id": "74792d64657669636500"},
            options={},
        )
        coordinator = self.coordinator_module.TuyaBLELockCoordinator(
            FakeHass(),
            entry,
            ble_device=None,
            session=session,
            profile=profile,
        )
        coordinator._reset_idle_timer = lambda: None
        return coordinator, session

    def test_rejects_nonzero_lock_result_code(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()

            async def fetch_status():
                coordinator.raw_dps[71] = b"\xff\xff\x00\x02"

            coordinator._fetch_status = fetch_status

            with self.assertRaises(FakeUpdateFailed):
                await coordinator._async_send_lock_action(action_unlock=True, allow_retry=False)

        asyncio.run(scenario())

    def test_clears_stale_lock_result_before_command(self):
        async def scenario():
            coordinator, session = self.make_coordinator()
            coordinator.raw_dps[71] = b"\xff\xff\x00\x02"

            async def fetch_status():
                return None

            coordinator._fetch_status = fetch_status

            await coordinator._async_send_lock_action(action_unlock=True, allow_retry=False)

            self.assertEqual(len(session.sent), 1)
            self.assertNotIn(71, coordinator.raw_dps)
            self.assertEqual(coordinator.data, coordinator.state)

        asyncio.run(scenario())

    def test_ignores_older_dp71_status_reports(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            coordinator._profile["state_map"] = {"71": {"key": "lock_state", "parse": "dp71_lock_state"}}
            newer_locked = bytes.fromhex("0001ffff343939343536363300000000c80000")
            older_unlocked = bytes.fromhex("0001ffff343939343536363301000000640000")

            coordinator._process_dp_reports([{"id": 71, "raw": newer_locked}])
            coordinator._process_dp_reports([{"id": 71, "raw": older_unlocked}])

            self.assertTrue(coordinator.state["lock_state"])
            self.assertEqual(coordinator.raw_dps[71], newer_locked)

        asyncio.run(scenario())

    def test_background_poll_disconnects_when_it_opened_ble_connection(self):
        async def scenario():
            coordinator, session = self.make_coordinator()
            session.is_connected = False
            fetched = False

            async def refresh_status_from_cloud():
                return False

            async def fetch_status():
                nonlocal fetched
                fetched = True

            coordinator._async_refresh_status_from_cloud = refresh_status_from_cloud
            coordinator._fetch_status = fetch_status

            await coordinator._async_update_data()

            self.assertTrue(fetched)
            self.assertFalse(session.is_connected)

        asyncio.run(scenario())

    def test_status_sync_interval_uses_configured_seconds(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()

            self.assertEqual(coordinator.update_interval.total_seconds(), 2.0)

        asyncio.run(scenario())

    def test_background_poll_uses_gateway_lan_status_before_cloud_or_ble(self):
        async def scenario():
            coordinator, session = self.make_coordinator()
            session.is_connected = False
            coordinator._profile["status_sync_dps"] = [47]
            coordinator._profile["state_map"] = {"47": {"key": "motor_state", "parse": "bool"}}
            coordinator._profile["entities"]["lock"]["gateway_lan_status_listener"] = True
            coordinator._gateway_lan_status_config = {
                "gateway_id": "gw-1",
                "host": "192.168.1.25",
                "local_key": "key-1",
                "child_id": "ty-device",
                "child_cids": ("lock-uuid",),
                "version": 3.4,
                "timeout": 1.0,
            }

            def read_gateway_lan_status(config, source_dps):
                self.assertEqual(source_dps, (47,))
                self.assertEqual(config["host"], "192.168.1.25")
                return {"cid": "lock-uuid", "dps": [{"id": 47, "raw": b"\x01"}]}

            async def fetch_status():
                raise AssertionError("BLE status should not run when LAN status succeeds")

            coordinator._read_gateway_lan_status = read_gateway_lan_status
            coordinator._fetch_status = fetch_status

            await coordinator._async_update_data()

            self.assertTrue(coordinator.state["motor_state"])
            self.assertFalse(session.is_connected)

        asyncio.run(scenario())

    def test_background_poll_prefers_gateway_lan_before_openapi_when_enabled(self):
        async def scenario():
            coordinator, session = self.make_coordinator()
            session.is_connected = False
            coordinator._profile["entities"]["lock"].update(
                {
                    "openapi_status_sync": True,
                    "gateway_lan_status_listener": True,
                }
            )
            events = []

            async def refresh_status_from_cloud():
                events.append("cloud")
                raise AssertionError("Cloud status should not run when LAN status succeeds")

            async def refresh_status_from_gateway_lan():
                events.append("lan")
                return True

            async def fetch_status():
                raise AssertionError("BLE status should not run when OpenAPI succeeds")

            coordinator._async_refresh_status_from_cloud = refresh_status_from_cloud
            coordinator._async_refresh_status_from_gateway_lan = refresh_status_from_gateway_lan
            coordinator._fetch_status = fetch_status

            await coordinator._async_update_data()

            self.assertEqual(events, ["lan"])
            self.assertFalse(session.is_connected)

        asyncio.run(scenario())

    def test_gateway_lan_status_start_is_deferred_while_hass_is_starting(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            coordinator._profile["entities"]["lock"]["gateway_lan_status_listener"] = True

            started = await coordinator.async_start_gateway_lan_status_listener()
            handle = coordinator._gateway_lan_status_start_handle

            self.assertTrue(started)
            self.assertIsNotNone(handle)
            self.assertIsNone(coordinator._gateway_lan_status_task)

            await coordinator.async_stop_gateway_lan_status_listener()

            self.assertTrue(handle.cancelled())

        asyncio.run(scenario())

    def test_gateway_lan_status_refresh_times_out_executor_read(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            coordinator.hass = SlowExecutorHass()
            coordinator._profile["status_sync_dps"] = [47]
            coordinator._profile["entities"]["lock"].update(
                {
                    "gateway_lan_status_listener": True,
                    "gateway_lan_status_read_timeout_seconds": 0.01,
                }
            )
            coordinator._gateway_lan_status_config = {
                "gateway_id": "gw-1",
                "host": "192.168.1.25",
                "local_key": "key-1",
                "child_id": "ty-device",
                "child_cids": ("lock-uuid",),
                "version": 3.4,
                "timeout": 1.0,
            }

            refreshed = await coordinator._async_refresh_status_from_gateway_lan()

            self.assertFalse(refreshed)
            self.assertEqual(coordinator._gateway_lan_status_failures, 1)

        asyncio.run(scenario())

    def test_gateway_lan_status_refresh_clears_cache_after_repeated_failures(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            coordinator._profile["status_sync_dps"] = [47]
            coordinator._profile["entities"]["lock"]["gateway_lan_status_listener"] = True
            coordinator._gateway_lan_status_config = {
                "gateway_id": "gw-1",
                "host": "192.168.1.25",
                "local_key": "key-1",
                "child_id": "ty-device",
                "child_cids": ("lock-uuid",),
                "version": 3.4,
                "timeout": 1.0,
            }

            def read_gateway_lan_status(config, source_dps):
                raise TimeoutError("gateway did not answer")

            coordinator._read_gateway_lan_status = read_gateway_lan_status

            self.assertFalse(await coordinator._async_refresh_status_from_gateway_lan())
            self.assertIsNotNone(coordinator._gateway_lan_status_config)
            self.assertFalse(await coordinator._async_refresh_status_from_gateway_lan())
            self.assertFalse(await coordinator._async_refresh_status_from_gateway_lan())
            self.assertIsNone(coordinator._gateway_lan_status_config)

        asyncio.run(scenario())

    def test_gateway_lan_status_refresh_clears_cache_after_empty_reads(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            coordinator._profile["status_sync_dps"] = [47]
            coordinator._profile["entities"]["lock"]["gateway_lan_status_listener"] = True
            coordinator._gateway_lan_status_config = {
                "gateway_id": "gw-1",
                "host": "192.168.1.25",
                "local_key": "key-1",
                "child_id": "ty-device",
                "child_cids": ("lock-uuid",),
                "version": 3.4,
                "timeout": 1.0,
            }

            def read_gateway_lan_status(config, source_dps):
                return {"cid": "", "dps": []}

            coordinator._read_gateway_lan_status = read_gateway_lan_status

            self.assertFalse(await coordinator._async_refresh_status_from_gateway_lan())
            self.assertFalse(await coordinator._async_refresh_status_from_gateway_lan())
            self.assertFalse(await coordinator._async_refresh_status_from_gateway_lan())
            self.assertIsNone(coordinator._gateway_lan_status_config)

        asyncio.run(scenario())

    def test_unlock_refreshes_cloud_payload_before_command(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            coordinator._profile["entities"]["lock"]["use_cloud_check_payload"] = True
            events = []

            async def refresh_check_code_from_cloud(*, force=False):
                events.append(f"refresh:{force}")

            async def pair_central_from_cloud():
                events.append("pair")

            async def send_lock_action(*, action_unlock, allow_retry):
                self.assertTrue(action_unlock)
                self.assertTrue(allow_retry)
                events.append("send")

            coordinator._async_refresh_check_code_from_cloud = refresh_check_code_from_cloud
            coordinator._async_pair_central_from_cloud = pair_central_from_cloud
            coordinator._async_send_lock_action = send_lock_action

            await coordinator.async_unlock()

            self.assertEqual(events, ["refresh:True", "pair", "send"])

        asyncio.run(scenario())

    def test_gateway_preferred_unlock_tries_gateway_before_ble(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            coordinator._profile["entities"]["lock"]["preferred_control"] = "gateway"
            events = []

            async def gateway_lock_action(*, action_unlock):
                events.append(("gateway", action_unlock))
                return True

            async def refresh_check_code_from_cloud(*, force=False):
                events.append(("refresh", force))

            async def pair_central_from_cloud():
                events.append(("pair", None))

            async def send_lock_action(*, action_unlock, allow_retry):
                events.append(("ble", action_unlock, allow_retry))

            coordinator._async_send_gateway_lock_action = gateway_lock_action
            coordinator._async_refresh_check_code_from_cloud = refresh_check_code_from_cloud
            coordinator._async_pair_central_from_cloud = pair_central_from_cloud
            coordinator._async_send_lock_action = send_lock_action

            await coordinator.async_unlock()

            self.assertEqual(events, [("gateway", True)])

        asyncio.run(scenario())

    def test_gateway_preferred_unlock_falls_back_to_ble_when_gateway_fails(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            coordinator._profile["entities"]["lock"]["preferred_control"] = "gateway"
            coordinator._profile["entities"]["lock"]["use_cloud_check_payload"] = True
            events = []

            async def gateway_lock_action(*, action_unlock):
                events.append(("gateway", action_unlock))
                return False

            async def refresh_check_code_from_cloud(*, force=False):
                events.append(("refresh", force))

            async def pair_central_from_cloud():
                events.append(("pair", None))

            async def send_lock_action(*, action_unlock, allow_retry):
                events.append(("ble", action_unlock, allow_retry))

            coordinator._async_send_gateway_lock_action = gateway_lock_action
            coordinator._async_refresh_check_code_from_cloud = refresh_check_code_from_cloud
            coordinator._async_pair_central_from_cloud = pair_central_from_cloud
            coordinator._async_send_lock_action = send_lock_action

            await coordinator.async_unlock()

            self.assertEqual(
                events,
                [
                    ("gateway", True),
                    ("refresh", True),
                    ("pair", None),
                    ("ble", True, True),
                ],
            )

        asyncio.run(scenario())

    def make_strict_gateway(self):
        coordinator, session = self.make_coordinator()
        coordinator._profile.update({
            "status_sync_dps": [9, 47],
            "state_map": {"47": {"key": "motor_state", "parse": "bool"}},
        })
        coordinator._lock_cfg().update({
            "preferred_control": "gateway",
            "gateway_control_fallback_on_unconfirmed": False,
            "motor_state_unlock_requires_command": True,
            "motor_state_true_is_unlocked": True,
            "gateway_control_verify_seconds": 0,
            "openapi_status_sync": True,
        })
        module = self.coordinator_module
        coordinator._cloud_credentials = lambda: {
            module.CONF_TUYA_ACCESS_ID: "test",
            module.CONF_TUYA_ACCESS_SECRET: "fake",
            module.CONF_TUYA_REGION: "eu",
        }
        return coordinator, session

    def test_negative_missing_and_ambiguous_results_do_not_replay_over_ble(self):
        async def scenario():
            for response, outcome in (
                ({"success": True, "result": False}, "operation_rejected"),
                ({"success": True}, "invalid_response"),
                ({"success": True, "result": "true"}, "invalid_response"),
                ({"success": False, "code": 1106, "msg": "private"}, "api_rejected"),
                (None, "api_rejected"),
                (TimeoutError("private"), "transport_error"),
            ):
                coordinator, session = self.make_strict_gateway()
                coordinator._async_refresh_status_from_openapi = AsyncMock()
                with patch.object(self.coordinator_module, "async_operate_openapi_door",
                                  AsyncMock(side_effect=[response])) as request:
                    with self.assertRaises(FakeUpdateFailed) as ctx:
                        await coordinator.async_unlock()
                    self.assertNotIn("private", str(ctx.exception))
                    self.assertEqual(coordinator.last_command_status, outcome)
                    self.assertEqual(coordinator.last_api_code, 1106 if outcome == "api_rejected" and response else None)
                    request.assert_awaited_once()
                    coordinator._async_refresh_status_from_openapi.assert_not_awaited()
                    self.assertEqual(session.sent, [])
        asyncio.run(scenario())

    def test_stale_missing_or_invalid_motor_data_is_never_confirmation(self):
        async def scenario():
            for raw in (b"\x01", b"\x02", b"", b"false", None):
                coordinator, session = self.make_strict_gateway()
                coordinator._process_dp_reports([{"id": 47, "raw": b"\x01"}])
                async def refresh(dps):
                    if raw is not None:
                        coordinator._process_dp_reports([{"id": 47, "raw": raw}])
                    return True
                coordinator._async_refresh_status_from_openapi = refresh
                with patch.object(self.coordinator_module, "async_operate_openapi_door",
                                  AsyncMock(return_value={"success": True, "result": True})):
                    with self.assertRaises(FakeUpdateFailed):
                        await coordinator.async_unlock()
                self.assertEqual(coordinator.last_command_status, "unconfirmed")
                self.assertEqual(session.sent, [])
        asyncio.run(scenario())

    def test_fresh_motor_transition_confirms_both_directions(self):
        async def scenario():
            for unlock in (False, True):
                coordinator, session = self.make_strict_gateway()
                coordinator._process_dp_reports([{"id": 47, "raw": bytes([not unlock])}])
                async def refresh(dps):
                    coordinator._process_dp_reports([{"id": 47, "raw": bytes([unlock])}])
                    return True
                coordinator._async_refresh_status_from_openapi = refresh
                with patch.object(self.coordinator_module, "async_operate_openapi_door",
                                  AsyncMock(return_value={"success": True, "result": True})):
                    await (coordinator.async_unlock() if unlock else coordinator.async_lock())
                self.assertEqual(coordinator.last_command_status, "confirmed")
                self.assertEqual(session.sent, [])
        asyncio.run(scenario())

    def test_motor_event_interrupts_slow_cloud_read_and_cancels_worker(self):
        async def scenario():
            coordinator, _ = self.make_strict_gateway()
            coordinator._lock_cfg()["gateway_control_verify_seconds"] = 15
            started = asyncio.Event()
            stopped = asyncio.Event()
            async def slow(dps):
                started.set()
                try:
                    await asyncio.sleep(30)
                finally:
                    stopped.set()
            coordinator._async_refresh_status_from_openapi = slow
            coordinator._process_dp_reports([{"id": 47, "raw": b"\x00"}])
            with patch.object(self.coordinator_module, "async_operate_openapi_door",
                              AsyncMock(return_value={"success": True, "result": True})) as operation:
                task = asyncio.create_task(coordinator.async_unlock())
                await asyncio.wait_for(started.wait(), 1)
                coordinator._process_dp_reports([{"id": 47, "raw": b"\x01"}], source="lan")
                await asyncio.wait_for(task, 0.5)
                operation.assert_awaited_once()
            self.assertTrue(stopped.is_set())
            self.assertEqual(coordinator.confirmation_source, "lan")
            self.assertEqual(coordinator.last_command_status, "confirmed")
        asyncio.run(scenario())

    def test_stale_shadow_and_duplicate_lan_do_not_confirm_on_timeout(self):
        async def scenario():
            coordinator, _ = self.make_strict_gateway()
            coordinator._lock_cfg()["gateway_control_verify_seconds"] = 0.85
            coordinator._process_dp_reports([{"id": 47, "raw": b"\x00"}])
            async def no_transition(dps):
                coordinator._process_dp_reports([{"id": 47, "raw": b"\x00"}], source="lan")
                return True
            coordinator._async_refresh_status_from_openapi = no_transition
            cloud = sys.modules["custom_components.tuya_ble_lock.tuya_cloud"]
            with patch.object(cloud, "async_read_motor_property",
                              AsyncMock(return_value=(1, True)), create=True) as read, \
                    patch.object(self.coordinator_module, "async_operate_openapi_door",
                                 AsyncMock(return_value={"success": True, "result": True})) as operation:
                with self.assertRaises(FakeUpdateFailed):
                    await coordinator.async_unlock()
                read.assert_awaited_once()
                operation.assert_awaited_once()
            self.assertFalse(coordinator.state["motor_state"])
            self.assertEqual(coordinator.last_command_status, "unconfirmed")
            self.assertIsNone(coordinator.confirmation_source)
            self.assertIsNone(coordinator.confirmation_ms)
        asyncio.run(scenario())

    async def timed_out_cloud_unlock(self, initial=False):
        coordinator, session = self.make_strict_gateway()
        coordinator._cloud_only = True
        coordinator._process_dp_reports([{"id": 47, "raw": bytes([initial])}], source="openapi")
        coordinator._async_refresh_status_from_openapi = AsyncMock(return_value=False)
        with patch.object(self.coordinator_module, "async_operate_openapi_door",
                          AsyncMock(return_value={"success": True, "result": True})) as operation:
            with self.assertRaises(FakeUpdateFailed):
                await coordinator.async_unlock()
            operation.assert_awaited_once()
        self.assertEqual(coordinator.last_command_status, "unconfirmed")
        self.assertEqual(session.sent, [])
        return coordinator

    def test_delayed_transition_after_stale_locked_polls_no_retry(self):
        async def scenario():
            c = await self.timed_out_cloud_unlock()
            c._command_started -= 17
            def snapshot(value):
                c._process_dp_reports([{"id": 47, "raw": bytes([value])}], source="openapi")
            snapshot(False)
            snapshot(False)
            self.assertTrue(c.locked_snapshot_uncertain)
            snapshot(True)
            self.assertEqual(c.last_command_status, "unconfirmed")
            snapshot(True)
            self.assertEqual(c.last_command_status, "confirmed")
            self.assertEqual(c.late_confirmation_report, c.motor_reports)
            self.assertGreaterEqual(c.confirmation_ms, 17000)
            self.assertFalse(c.awaiting_motor)
            self.assertEqual(c.confirmation_source, "openapi")
            snapshot(True)
            self.assertNotEqual(c.late_confirmation_report, c.motor_reports)
        asyncio.run(scenario())

    def test_late_feedback_expires_and_repeated_values_never_unlock(self):
        async def scenario():
            for initial, delay in ((False, 46), (True, 16)):
                c = await self.timed_out_cloud_unlock(initial)
                c._command_started -= delay
                for _ in range(3):
                    c._process_dp_reports([{"id": 47, "raw": b"\x01"}], source="openapi")
                self.assertEqual(c.last_command_status, "unconfirmed")
                self.assertEqual(c.late_confirmation_report, 0)
        asyncio.run(scenario())

    def test_superseding_or_rejected_operation_invalidates_old_confirmation(self):
        async def scenario():
            c = await self.timed_out_cloud_unlock()
            with patch.object(self.coordinator_module, "async_operate_openapi_door",
                              AsyncMock(return_value={"success": False})):
                with self.assertRaises(FakeUpdateFailed):
                    await c.async_lock()
            for _ in range(2):
                c._process_dp_reports([{"id": 47, "raw": b"\x01"}], source="openapi")
            self.assertFalse(c.awaiting_motor)
            self.assertEqual(c.late_confirmation_report, 0)
            self.assertEqual(c.last_command_status, "api_rejected")
        asyncio.run(scenario())

    def test_report_log_confirms_only_new_event_and_stale_status_cannot_reverse_it(self):
        async def scenario():
            c = await self.timed_out_cloud_unlock(initial=True)
            c._issued_ms -= 5000
            cloud = sys.modules["custom_components.tuya_ble_lock.tuya_cloud"]
            events = [(c._issued_ms, True), (c._issued_ms + 90000, True),
                      (c._issued_ms + 100, True), (c._issued_ms + 10, False)]
            with patch.object(cloud, "async_read_motor_log", AsyncMock(side_effect=events), create=True):
                for _ in range(2):
                    await c._async_read_dated_motor("report_log")
                    self.assertTrue(c.awaiting_motor)
                await c._async_read_dated_motor("report_log")
                self.assertEqual(c.last_command_status, "confirmed")
                self.assertEqual(c.confirmation_source, "report_log")
                self.assertTrue(c._awaiting_snapshot)
                await c._async_read_dated_motor("report_log")
                c._process_dp_reports([{"id": 47, "raw": b"\x00"}], source="openapi")
                self.assertTrue(c.state["motor_state"])
                c._process_dp_reports([{"id": 47, "raw": b"\x01"}], source="openapi")
                self.assertFalse(c._awaiting_snapshot)
                c._process_dp_reports([{"id": 47, "raw": b"\x00"}], source="openapi")
                self.assertFalse(c.state["motor_state"])
        asyncio.run(scenario())

    def test_shadow_checks_cover_late_foreground_feedback_even_when_snapshot_already_matches(self):
        async def scenario():
            c, _ = self.make_strict_gateway()
            c._cloud_only = True
            c._process_dp_reports([{"id": 47, "raw": bytes([1])}], source="openapi")
            c._motor_baseline = True
            c._command_started = self.coordinator_module.time.monotonic() - 9
            c._issued_ms = self.coordinator_module.time.time_ns() // 1_000_000 - 9000
            c._motor_target = True
            c.last_command_status = "awaiting_confirmation"
            elapsed = 0
            async def delay(value):
                nonlocal elapsed
                elapsed += value
                if elapsed >= 15:
                    raise asyncio.CancelledError
            async def shadow(*args):
                return (c._issued_ms + (8800 if elapsed >= 8.8 else -1000), True)
            cloud = sys.modules["custom_components.tuya_ble_lock.tuya_cloud"]
            with patch.object(cloud, "async_read_motor_property", side_effect=shadow, create=True), \
                    patch.object(asyncio, "sleep", side_effect=delay):
                with self.assertRaises(asyncio.CancelledError):
                    await c._async_watch_motor("shadow", (47,))
            self.assertEqual(c._last_event_ms, c._issued_ms + 8800)
            self.assertTrue(await c._async_wait_for_motor(True, c._motor_revision, (47,)))
            self.assertEqual(c._motor_source, "shadow")
        asyncio.run(scenario())

    def test_external_motor_change_at_idle_accelerates_second_poll(self):
        async def scenario():
            c, _ = self.make_strict_gateway()
            c._cloud_only = True
            c._normal_interval = self.coordinator_module.timedelta(seconds=60)
            c._process_dp_reports([{"id": 47, "raw": bytes([0])}], source="openapi")
            c._update_cloud_interval()
            self.assertEqual(c.update_interval.total_seconds(), 2)
            c._fast_poll_until = 0
            c._process_dp_reports([{"id": 47, "raw": bytes([0])}], source="openapi")
            c._update_cloud_interval()
            self.assertEqual(c.update_interval.total_seconds(), 60)
        asyncio.run(scenario())

    def test_cloud_authority_ignores_stale_lan_and_bluetooth_motor_reports(self):
        async def scenario():
            coordinator, _ = self.make_strict_gateway()
            coordinator._cloud_only = True
            coordinator._async_refresh_status_from_gateway_lan = AsyncMock(return_value=True)
            coordinator._async_ensure_connected = AsyncMock()
            async def current(dps):
                coordinator._process_dp_reports([{"id": 47, "raw": b"\x00"}], source="openapi")
                return True
            coordinator._async_refresh_status_from_openapi = current
            await coordinator._async_update_data()
            for source in ("lan", "push"):
                coordinator._process_dp_reports([{"id": 47, "raw": b"\x01"}], source=source)
            self.assertFalse(coordinator.state["motor_state"])
            self.assertEqual(coordinator.motor_reports, 1)
            self.assertEqual(coordinator._motor_source, "openapi")
            coordinator._async_refresh_status_from_gateway_lan.assert_not_awaited()
            coordinator._async_ensure_connected.assert_not_awaited()
        asyncio.run(scenario())

    def test_cloud_failure_does_not_substitute_a_cached_position(self):
        async def scenario():
            coordinator, _ = self.make_strict_gateway()
            coordinator._cloud_only = True
            coordinator._async_refresh_status_from_openapi = AsyncMock(return_value=True)
            coordinator._async_refresh_status_from_mobile_cloud = AsyncMock(return_value=False)
            coordinator._async_refresh_status_from_gateway_lan = AsyncMock(return_value=True)
            with self.assertRaises(FakeUpdateFailed):
                await coordinator._async_update_data()
            coordinator._async_refresh_status_from_mobile_cloud.assert_awaited_once()
            coordinator._async_refresh_status_from_gateway_lan.assert_not_awaited()
        asyncio.run(scenario())

    def test_cloud_startup_and_active_polling(self):
        async def scenario():
            coordinator, session = self.make_strict_gateway()
            coordinator._cloud_only = True
            coordinator.async_refresh = AsyncMock()
            await coordinator.async_one_shot_status()
            coordinator.async_refresh.assert_awaited_once()
            self.assertFalse(session.sent)
            coordinator._update_cloud_interval()
            self.assertEqual(coordinator.update_interval.total_seconds(), 2)
            coordinator._fast_poll_until = 0
            coordinator._update_cloud_interval()
            self.assertEqual(coordinator.update_interval, coordinator._normal_interval)
        asyncio.run(scenario())

    def test_mobile_status_can_win_before_openapi_times_out(self):
        async def scenario():
            coordinator, _ = self.make_strict_gateway()
            coordinator._lock_cfg().update({"gateway_control_verify_seconds": 15,
                                            "gateway_control_verify_mobile_fallback": True})
            coordinator._process_dp_reports([{"id": 47, "raw": b"\x01"}])
            async def mobile(dps):
                coordinator._process_dp_reports([{"id": 47, "raw": b"\x00"}], source="mobile")
                return True
            coordinator._async_refresh_status_from_mobile_cloud = mobile
            coordinator._async_refresh_status_from_openapi = AsyncMock(return_value=False)
            with patch.object(self.coordinator_module, "async_operate_openapi_door",
                              AsyncMock(return_value={"success": True, "result": True})):
                await asyncio.wait_for(coordinator.async_lock(), 1)
            self.assertEqual(coordinator.confirmation_source, "mobile")
        asyncio.run(scenario())

    def test_lan_listener_is_owned_by_entry_and_stopped(self):
        async def scenario():
            coordinator, session = self.make_strict_gateway()
            coordinator._lock_cfg()["gateway_lan_status_listener"] = True
            coordinator.hass.is_running = True
            coordinator._entry.async_create_background_task = lambda hass, coro, name: asyncio.create_task(coro)
            await coordinator.async_start_gateway_lan_status_listener()
            task = coordinator._gateway_lan_status_task
            self.assertIsNotNone(task)
            await coordinator.async_stop()
            self.assertTrue(task.cancelled())
            self.assertFalse(session.is_connected)
        asyncio.run(scenario())

    def test_diagnostics_do_not_serialize_profile_or_entry(self):
        async def scenario():
            coordinator, _ = self.make_strict_gateway()
            module = importlib.import_module("custom_components.tuya_ble_lock.diagnostics")
            entry = SimpleNamespace(runtime_data=SimpleNamespace(coordinator=coordinator))
            result = await module.async_get_config_entry_diagnostics(None, entry)
            self.assertEqual(result["command"]["status"], "not_run")
            self.assertNotIn("virtual_id", str(result))
            self.assertNotIn("check_code", str(result))
            self.assertNotIn("fake", str(result))
        asyncio.run(scenario())

    def test_address_change_recovers_using_verified_gateway_identity(self):
        async def scenario():
            coordinator, _ = self.make_strict_gateway()
            module = self.coordinator_module
            coordinator._entry.options.update({module.CONF_GATEWAY_HOST: "192.168.10.2"})
            coordinator._entry.data["device_uuid"] = "lock-child"
            coordinator._lock_cfg()["gateway_lan_status_listener"] = True
            devices = [
                {"devId": "ty-device", "gid": "home", "localKey": "shared"},
                {"devId": "parent", "gid": "home", "name": "Gateway", "localKey": "shared"},
            ]
            inventory = AsyncMock(return_value=({"success": True}, devices))
            stubs = types.ModuleType("custom_components.tuya_ble_lock.mobile_session")
            stubs.async_get_mobile_client = AsyncMock()
            with patch.dict(sys.modules, {stubs.__name__: stubs}):
                lan = importlib.import_module("custom_components.tuya_ble_lock.tuya_lan_probe")
                with patch.object(lan, "_async_fetch_mobile_inventory", inventory), \
                        patch.object(module, "find_gateway_host", return_value="192.168.10.8") as find:
                    current = await coordinator._async_get_gateway_lan_status_config()
                    self.assertEqual(current["host"], "192.168.10.2")
                    for _ in range(3):
                        coordinator._lan_failure("read_error")
                    self.assertIsNone(coordinator._gateway_lan_status_config)
                    self.assertFalse(await coordinator._async_refresh_status_from_gateway_lan())
                    current = await coordinator._async_get_gateway_lan_status_config()
                    self.assertEqual(current["host"], "192.168.10.8")
                    self.assertEqual(current["child_cids"][0], "lock-child")
                    find.assert_called_once_with("parent")
        asyncio.run(scenario())

    def test_gateway_control_uses_openapi_door_operate_and_verifies_status(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            module = self.coordinator_module
            coordinator._entry.data.update(
                {
                    module.CONF_TUYA_EMAIL: "user@example.com",
                    module.CONF_TUYA_PASSWORD: "secret",
                    module.CONF_TUYA_COUNTRY: "31",
                    module.CONF_TUYA_REGION: "eu",
                    module.CONF_TUYA_ACCESS_ID: "access-id",
                    module.CONF_TUYA_ACCESS_SECRET: "access-secret",
                }
            )
            coordinator._profile["entities"]["lock"].update(
                {
                    "preferred_control": "gateway",
                    "motor_state_true_is_unlocked": True,
                }
            )
            events = []

            async def operate_openapi_door(*args, **kwargs):
                events.append(("operate", kwargs["open_door"]))
                return {"success": True, "result": True}

            async def refresh_status_from_openapi(source_dps):
                events.append(("refresh", source_dps))
                coordinator.state["motor_state"] = True
                return True

            old_operate = module.async_operate_openapi_door
            module.async_operate_openapi_door = operate_openapi_door
            coordinator._async_refresh_status_from_openapi = refresh_status_from_openapi
            try:
                sent = await coordinator._async_send_gateway_lock_action(action_unlock=True)
            finally:
                module.async_operate_openapi_door = old_operate

            self.assertTrue(sent)
            self.assertEqual(events, [("operate", True), ("refresh", ())])

        asyncio.run(scenario())

    def test_gateway_command_verification_prefers_motor_state_over_stale_lock_state(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            coordinator._profile["entities"]["lock"].update(
                {
                    "motor_state_true_is_unlocked": True,
                }
            )
            coordinator.state["motor_state"] = True
            coordinator.state["lock_state"] = True

            self.assertTrue(coordinator._command_target_matches_state(action_unlock=True))

        asyncio.run(scenario())

    def test_gateway_control_falls_back_when_openapi_status_does_not_reach_target(self):
        async def scenario():
            coordinator, session = self.make_coordinator()
            module = self.coordinator_module
            coordinator._entry.data.update(
                {
                    module.CONF_TUYA_EMAIL: "user@example.com",
                    module.CONF_TUYA_PASSWORD: "secret",
                    module.CONF_TUYA_COUNTRY: "31",
                    module.CONF_TUYA_REGION: "eu",
                    module.CONF_TUYA_ACCESS_ID: "access-id",
                    module.CONF_TUYA_ACCESS_SECRET: "access-secret",
                }
            )
            coordinator._profile["entities"]["lock"].update(
                {
                    "preferred_control": "gateway",
                    "motor_state_true_is_unlocked": True,
                    "gateway_control_verify_seconds": 0,
                }
            )
            events = []

            async def operate_openapi_door(*args, **kwargs):
                events.append(("operate", kwargs["open_door"]))
                return {"success": True, "result": True}

            async def refresh_status_from_openapi(source_dps):
                events.append(("refresh", source_dps))
                coordinator.state["motor_state"] = False
                return True

            async def refresh_check_code_from_cloud(*, force=False):
                events.append(("cloud", force))

            async def ensure_connected():
                events.append(("connect", None))
                session.is_connected = True

            async def pair_central_from_cloud():
                events.append(("pair", None))

            async def send_lock_action(*, action_unlock, allow_retry):
                events.append(("ble", action_unlock, allow_retry))

            old_operate = module.async_operate_openapi_door
            module.async_operate_openapi_door = operate_openapi_door
            coordinator._async_refresh_status_from_openapi = refresh_status_from_openapi
            coordinator._async_refresh_check_code_from_cloud = refresh_check_code_from_cloud
            coordinator._async_ensure_connected = ensure_connected
            coordinator._async_pair_central_from_cloud = pair_central_from_cloud
            coordinator._async_send_lock_action = send_lock_action
            try:
                await coordinator.async_unlock()
            finally:
                module.async_operate_openapi_door = old_operate

            self.assertEqual(
                events,
                [
                    ("operate", True),
                    ("refresh", ()),
                    ("cloud", False),
                    ("connect", None),
                    ("pair", None),
                    ("ble", True, True),
                ],
            )

        asyncio.run(scenario())

    def test_gateway_control_can_skip_ble_fallback_when_openapi_command_is_unconfirmed(self):
        async def scenario():
            coordinator, session = self.make_coordinator()
            module = self.coordinator_module
            coordinator._entry.data.update(
                {
                    module.CONF_TUYA_EMAIL: "user@example.com",
                    module.CONF_TUYA_PASSWORD: "secret",
                    module.CONF_TUYA_COUNTRY: "31",
                    module.CONF_TUYA_REGION: "eu",
                    module.CONF_TUYA_ACCESS_ID: "access-id",
                    module.CONF_TUYA_ACCESS_SECRET: "access-secret",
                }
            )
            coordinator._profile["entities"]["lock"].update(
                {
                    "preferred_control": "gateway",
                    "motor_state_true_is_unlocked": True,
                    "gateway_control_verify_seconds": 0,
                    "gateway_control_fallback_on_unconfirmed": False,
                }
            )
            events = []

            async def operate_openapi_door(*args, **kwargs):
                events.append(("operate", kwargs["open_door"]))
                return {"success": True, "result": True}

            async def refresh_status_from_openapi(source_dps):
                events.append(("refresh", source_dps))
                coordinator.state["motor_state"] = False
                return True

            async def refresh_check_code_from_cloud(*, force=False):
                events.append(("cloud", force))

            async def ensure_connected():
                events.append(("connect", None))
                session.is_connected = True

            async def pair_central_from_cloud():
                events.append(("pair", None))

            async def send_lock_action(*, action_unlock, allow_retry):
                events.append(("ble", action_unlock, allow_retry))

            old_operate = module.async_operate_openapi_door
            module.async_operate_openapi_door = operate_openapi_door
            coordinator._async_refresh_status_from_openapi = refresh_status_from_openapi
            coordinator._async_refresh_check_code_from_cloud = refresh_check_code_from_cloud
            coordinator._async_ensure_connected = ensure_connected
            coordinator._async_pair_central_from_cloud = pair_central_from_cloud
            coordinator._async_send_lock_action = send_lock_action
            try:
                with self.assertRaises(FakeUpdateFailed):
                    await coordinator.async_unlock()
            finally:
                module.async_operate_openapi_door = old_operate

            self.assertEqual(events, [("operate", True), ("refresh", ())])

        asyncio.run(scenario())

    def test_gateway_control_can_confirm_with_mobile_cloud_after_stale_openapi_status(self):
        async def scenario():
            coordinator, session = self.make_coordinator()
            module = self.coordinator_module
            coordinator._entry.data.update(
                {
                    module.CONF_TUYA_EMAIL: "user@example.com",
                    module.CONF_TUYA_PASSWORD: "secret",
                    module.CONF_TUYA_COUNTRY: "31",
                    module.CONF_TUYA_REGION: "eu",
                    module.CONF_TUYA_ACCESS_ID: "access-id",
                    module.CONF_TUYA_ACCESS_SECRET: "access-secret",
                }
            )
            coordinator._profile.update(
                {
                    "status_sync_dps": [47],
                    "state_map": {"47": {"key": "motor_state", "parse": "bool"}},
                }
            )
            coordinator._profile["entities"]["lock"].update(
                {
                    "preferred_control": "gateway",
                    "motor_state_true_is_unlocked": True,
                    "gateway_control_verify_seconds": 0,
                    "gateway_control_fallback_on_unconfirmed": False,
                    "gateway_control_verify_mobile_fallback": True,
                }
            )
            events = []

            async def operate_openapi_door(*args, **kwargs):
                events.append(("operate", kwargs["open_door"]))
                return {"success": True, "result": True}

            async def refresh_status_from_openapi(source_dps):
                events.append(("openapi", source_dps))
                coordinator.state["motor_state"] = False
                return True

            async def fetch_cloud_lock_bundle(*args, **kwargs):
                events.append(("mobile", kwargs["source_dps"]))
                return {"raw_dps": {47: b"\x01"}}

            async def refresh_check_code_from_cloud(*, force=False):
                events.append(("cloud", force))

            async def ensure_connected():
                events.append(("connect", None))
                session.is_connected = True

            async def pair_central_from_cloud():
                events.append(("pair", None))

            async def send_lock_action(*, action_unlock, allow_retry):
                events.append(("ble", action_unlock, allow_retry))

            old_operate = module.async_operate_openapi_door
            old_fetch_cloud = module.async_fetch_cloud_lock_bundle
            module.async_operate_openapi_door = operate_openapi_door
            module.async_fetch_cloud_lock_bundle = fetch_cloud_lock_bundle
            coordinator._async_refresh_status_from_openapi = refresh_status_from_openapi
            coordinator._async_refresh_check_code_from_cloud = refresh_check_code_from_cloud
            coordinator._async_ensure_connected = ensure_connected
            coordinator._async_pair_central_from_cloud = pair_central_from_cloud
            coordinator._async_send_lock_action = send_lock_action
            try:
                await coordinator.async_unlock()
            finally:
                module.async_operate_openapi_door = old_operate
                module.async_fetch_cloud_lock_bundle = old_fetch_cloud

            self.assertEqual(events, [("operate", True), ("openapi", (47,)), ("mobile", (47,))])
            self.assertTrue(coordinator.state["motor_state"])
            self.assertEqual(coordinator.data, coordinator.state)

        asyncio.run(scenario())

    def test_cloud_status_refresh_uses_credentials_from_entry_data(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            module = self.coordinator_module
            coordinator._entry.options = {}
            coordinator._entry.data.update(
                {
                    module.CONF_TUYA_EMAIL: "user@example.com",
                    module.CONF_TUYA_PASSWORD: "secret",
                    module.CONF_TUYA_COUNTRY: "31",
                    module.CONF_TUYA_REGION: "eu",
                }
            )
            coordinator._profile["status_sync_dps"] = [47]
            coordinator._profile["state_map"] = {"47": {"key": "motor_state", "parse": "bool"}}

            async def fetch_cloud_lock_bundle(*args, **kwargs):
                self.assertEqual(kwargs["email"], "user@example.com")
                self.assertEqual(kwargs["password"], "secret")
                self.assertEqual(kwargs["country_code"], "31")
                self.assertEqual(kwargs["region"], "eu")
                self.assertEqual(kwargs["device_id"], "ty-device")
                self.assertEqual(kwargs["source_dps"], (47,))
                return {"raw_dps": {47: b"\x01"}}

            old_fetch = module.async_fetch_cloud_lock_bundle
            module.async_fetch_cloud_lock_bundle = fetch_cloud_lock_bundle
            try:
                refreshed = await coordinator._async_refresh_status_from_cloud()
            finally:
                module.async_fetch_cloud_lock_bundle = old_fetch

            self.assertTrue(refreshed)
            self.assertEqual(coordinator.state["motor_state"], True)

        asyncio.run(scenario())

    def test_cloud_status_refresh_does_not_overwrite_newer_dp71(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            module = self.coordinator_module
            coordinator._entry.data.update(
                {
                    module.CONF_TUYA_EMAIL: "user@example.com",
                    module.CONF_TUYA_PASSWORD: "secret",
                    module.CONF_TUYA_COUNTRY: "31",
                    module.CONF_TUYA_REGION: "eu",
                }
            )
            coordinator._profile["status_sync_dps"] = [71]
            coordinator._profile["state_map"] = {"71": {"key": "lock_state", "parse": "dp71_lock_state"}}
            newer_locked = bytes.fromhex("0001ffff343939343536363300000000c80000")
            older_unlocked = bytes.fromhex("0001ffff343939343536363301000000640000")
            coordinator._process_dp_reports([{"id": 71, "raw": newer_locked}])

            async def fetch_cloud_lock_bundle(*args, **kwargs):
                return {"raw_dps": {71: older_unlocked}}

            old_fetch = module.async_fetch_cloud_lock_bundle
            module.async_fetch_cloud_lock_bundle = fetch_cloud_lock_bundle
            try:
                refreshed = await coordinator._async_refresh_status_from_cloud()
            finally:
                module.async_fetch_cloud_lock_bundle = old_fetch

            self.assertTrue(refreshed)
            self.assertTrue(coordinator.state["lock_state"])
            self.assertEqual(coordinator.raw_dps[71], newer_locked)

        asyncio.run(scenario())

    def test_openapi_status_refresh_uses_openapi_credentials_before_mobile_cloud(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            module = self.coordinator_module
            coordinator._entry.data.update(
                {
                    module.CONF_TUYA_EMAIL: "user@example.com",
                    module.CONF_TUYA_PASSWORD: "secret",
                    module.CONF_TUYA_COUNTRY: "31",
                    module.CONF_TUYA_REGION: "eu",
                    module.CONF_TUYA_ACCESS_ID: "access-id",
                    module.CONF_TUYA_ACCESS_SECRET: "access-secret",
                }
            )
            coordinator._profile["status_sync_dps"] = [71]
            coordinator._profile["entities"]["lock"]["openapi_status_sync"] = True
            coordinator._profile["entities"]["lock"]["gateway_status_code_map"] = {"manual_lock": 71}
            coordinator._profile["state_map"] = {"71": {"key": "lock_state", "parse": "dp71_lock_state"}}

            async def fetch_openapi_status_bundle(*args, **kwargs):
                self.assertEqual(kwargs["region"], "eu")
                self.assertEqual(kwargs["access_id"], "access-id")
                self.assertEqual(kwargs["access_secret"], "access-secret")
                self.assertEqual(kwargs["device_id"], "ty-device")
                self.assertEqual(kwargs["status_code_map"], {"manual_lock": 71})
                self.assertEqual(kwargs["source_dps"], (71,))
                return {
                    "raw_dps": {71: bytes.fromhex("0001ffff343939343536363300000000c80000")},
                    "status_summary": [("manual_lock", "bool")],
                }

            old_openapi = module.async_fetch_openapi_status_bundle
            module.async_fetch_openapi_status_bundle = fetch_openapi_status_bundle
            try:
                refreshed = await coordinator._async_refresh_status_from_cloud()
            finally:
                module.async_fetch_openapi_status_bundle = old_openapi

            self.assertTrue(refreshed)
            self.assertTrue(coordinator.state["lock_state"])

        asyncio.run(scenario())

    def test_gateway_status_listener_starts_with_credentials_from_entry_data(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            module = self.coordinator_module
            coordinator._entry.data.update(
                {
                    module.CONF_TUYA_EMAIL: "user@example.com",
                    module.CONF_TUYA_PASSWORD: "secret",
                    module.CONF_TUYA_COUNTRY: "31",
                    module.CONF_TUYA_REGION: "eu",
                }
            )
            coordinator._profile["entities"]["lock"]["gateway_status_listener"] = True
            events = []

            gateway_module = types.ModuleType("custom_components.tuya_ble_lock.tuya_gateway")

            class FakeListener:
                def __init__(self, hass, entry, profile, device_id, on_dps, *, credentials=None):
                    events.append(("init", device_id, credentials))
                    self.on_dps = on_dps

                async def async_start(self):
                    events.append(("start",))
                    return True

            gateway_module.TuyaGatewayStatusListener = FakeListener
            old_gateway = sys.modules.get("custom_components.tuya_ble_lock.tuya_gateway")
            sys.modules["custom_components.tuya_ble_lock.tuya_gateway"] = gateway_module
            try:
                started = await coordinator.async_start_gateway_status_listener()
            finally:
                if old_gateway is not None:
                    sys.modules["custom_components.tuya_ble_lock.tuya_gateway"] = old_gateway
                else:
                    sys.modules.pop("custom_components.tuya_ble_lock.tuya_gateway", None)

            self.assertTrue(started)
            self.assertEqual(
                events,
                [
                    (
                        "init",
                        "ty-device",
                        {
                            module.CONF_TUYA_EMAIL: "user@example.com",
                            module.CONF_TUYA_PASSWORD: "secret",
                            module.CONF_TUYA_COUNTRY: "31",
                            module.CONF_TUYA_REGION: "eu",
                        },
                    ),
                    ("start",),
                ],
            )

        asyncio.run(scenario())

    def test_gateway_status_listener_start_failure_schedules_retry(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            module = self.coordinator_module
            coordinator._entry.data.update(
                {
                    module.CONF_TUYA_EMAIL: "user@example.com",
                    module.CONF_TUYA_PASSWORD: "secret",
                    module.CONF_TUYA_COUNTRY: "31",
                    module.CONF_TUYA_REGION: "eu",
                }
            )
            coordinator._profile["entities"]["lock"]["gateway_status_listener"] = True

            gateway_module = types.ModuleType("custom_components.tuya_ble_lock.tuya_gateway")

            class FakeListener:
                def __init__(self, *args, **kwargs):
                    pass

                async def async_start(self):
                    raise RuntimeError("temporary DNS failure")

            gateway_module.TuyaGatewayStatusListener = FakeListener
            old_gateway = sys.modules.get("custom_components.tuya_ble_lock.tuya_gateway")
            sys.modules["custom_components.tuya_ble_lock.tuya_gateway"] = gateway_module
            try:
                started = await coordinator.async_start_gateway_status_listener()
            finally:
                if old_gateway is not None:
                    sys.modules["custom_components.tuya_ble_lock.tuya_gateway"] = old_gateway
                else:
                    sys.modules.pop("custom_components.tuya_ble_lock.tuya_gateway", None)

            self.assertFalse(started)
            handle = coordinator._gateway_status_retry_handle
            self.assertIsNotNone(handle)

            await coordinator.async_stop_gateway_status_listener()
            self.assertTrue(handle.cancelled())

        asyncio.run(scenario())

    def test_gateway_status_listener_permanent_failure_does_not_retry(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            module = self.coordinator_module
            coordinator._entry.data.update(
                {
                    module.CONF_TUYA_EMAIL: "user@example.com",
                    module.CONF_TUYA_PASSWORD: "secret",
                    module.CONF_TUYA_COUNTRY: "31",
                    module.CONF_TUYA_REGION: "eu",
                }
            )
            coordinator._profile["entities"]["lock"]["gateway_status_listener"] = True

            gateway_module = types.ModuleType("custom_components.tuya_ble_lock.tuya_gateway")

            class FakeListener:
                retryable = False

                def __init__(self, *args, **kwargs):
                    pass

                async def async_start(self):
                    return False

            gateway_module.TuyaGatewayStatusListener = FakeListener
            old_gateway = sys.modules.get("custom_components.tuya_ble_lock.tuya_gateway")
            sys.modules["custom_components.tuya_ble_lock.tuya_gateway"] = gateway_module
            try:
                started = await coordinator.async_start_gateway_status_listener()
            finally:
                if old_gateway is not None:
                    sys.modules["custom_components.tuya_ble_lock.tuya_gateway"] = old_gateway
                else:
                    sys.modules.pop("custom_components.tuya_ble_lock.tuya_gateway", None)

            self.assertFalse(started)
            self.assertIsNone(coordinator._gateway_status_retry_handle)

        asyncio.run(scenario())

    def test_ble_advertisement_listener_registers_for_device_address(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            coordinator._profile["entities"]["lock"]["ble_advertisement_listener"] = True
            coordinator._ble_device = SimpleNamespace(address="AA:BB:CC:DD:EE:FF")
            registrations = []

            components = sys.modules.get("homeassistant.components") or types.ModuleType("homeassistant.components")
            bluetooth = types.ModuleType("homeassistant.components.bluetooth")

            class BluetoothScanningMode:
                ACTIVE = "active"

            def async_register_callback(hass, callback, matcher, mode):
                registrations.append((hass, callback, matcher, mode))
                return lambda: registrations.append(("unsubscribed",))

            bluetooth.BluetoothScanningMode = BluetoothScanningMode
            bluetooth.async_register_callback = async_register_callback
            components.bluetooth = bluetooth
            sys.modules["homeassistant.components"] = components
            sys.modules["homeassistant.components.bluetooth"] = bluetooth

            started = await coordinator.async_start_ble_advertisement_listener()

            self.assertTrue(started)
            self.assertEqual(registrations[0][2], {"address": "AA:BB:CC:DD:EE:FF"})
            self.assertEqual(registrations[0][3], "active")

            await coordinator.async_stop_ble_advertisement_listener()
            self.assertEqual(registrations[-1], ("unsubscribed",))

        asyncio.run(scenario())

    def test_gateway_status_listener_stop_is_idempotent(self):
        async def scenario():
            coordinator, _session = self.make_coordinator()
            events = []

            class FakeListener:
                async def async_stop(self):
                    events.append("stop")

            coordinator._gateway_status_listener = FakeListener()

            await coordinator.async_stop_gateway_status_listener()
            await coordinator.async_stop_gateway_status_listener()

            self.assertEqual(events, ["stop"])
            self.assertIsNone(coordinator._gateway_status_listener)

        asyncio.run(scenario())

    def test_safe_exception_message_redacts_signed_tuya_urls(self):
        message = self.coordinator_module._safe_exception_message(
            RuntimeError(
                "200, message='bad mime', url='https://a1.tuyaeu.com/api.json?"
                "sid=session-secret&postData=%7B%22uid%22:%22user-id%22%7D&sign=abc123'"
            )
        )

        self.assertNotIn("session-secret", message)
        self.assertNotIn("user-id", message)
        self.assertNotIn("abc123", message)
        self.assertIn("<redacted>", message)


if __name__ == "__main__":
    unittest.main()

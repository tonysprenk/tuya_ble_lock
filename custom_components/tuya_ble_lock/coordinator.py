"""DataUpdateCoordinator for Tuya BLE lock."""

from __future__ import annotations

import asyncio
import logging
import re
import struct
import time
from datetime import timedelta
from typing import Any

from homeassistant.core import HomeAssistant, callback
from homeassistant.config_entries import ConfigEntry
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import (
    CONF_TUYA_COUNTRY,
    CONF_TUYA_EMAIL,
    CONF_TUYA_PASSWORD,
    CONF_TUYA_REGION,
    CONF_TUYA_ACCESS_ID,
    CONF_TUYA_ACCESS_SECRET,
    CONF_GATEWAY_HOST,
    CONF_GATEWAY_ID,
)
from .device_profiles import parse_dp_value
from .gateway_config import find_gateway_host, is_lan_host
from .tuya_cloud import (
    async_fetch_cloud_lock_bundle,
    async_fetch_openapi_status_bundle,
    async_operate_openapi_door,
)

_LOGGER = logging.getLogger(__name__)

# Check code — SYD8811 does NOT validate, H8 Pro rejects all-zeros.
DEFAULT_CHECK_CODE = b"12345678"
DEFAULT_CHECK_CODE_SOURCE_DPS = (73, 71)

# Keep command BLE sessions short so the Tuya app/gateway can reconnect quickly.
IDLE_DISCONNECT_SECONDS = 10
GATEWAY_STATUS_RETRY_SECONDS = 60
# Limit correlation to this process and one acknowledged, recent request.
MOTOR_FEEDBACK_WINDOW_SECONDS = 45
GATEWAY_LAN_STATUS_RESOLVE_RETRY_SECONDS = 30
GATEWAY_LAN_STATUS_FALLBACK_START_DELAY_SECONDS = 60


def _safe_exception_message(exc: Exception) -> str:
    """Return exception text without signed Tuya API query strings."""
    message = str(exc)
    if "api.json?" not in message:
        return message
    return re.sub(r"url='[^']+'", "url='<redacted>'", message)


class TuyaBLELockCoordinator(DataUpdateCoordinator):
    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, ble_device, session, profile: dict):
        super().__init__(
            hass,
            _LOGGER,
            name=f"Tuya BLE Lock {entry.title}",
            update_interval=timedelta(hours=12),
        )
        status_sync_seconds = profile.get("status_sync_seconds")
        if status_sync_seconds is not None:
            try:
                interval = timedelta(seconds=max(float(status_sync_seconds), 2.0))
            except (TypeError, ValueError):
                interval = timedelta(hours=12)
            self.update_interval = interval
            if hasattr(self, "_update_interval"):
                self._update_interval = interval
        self._entry = entry
        self._session = session
        self._ble_device = ble_device
        self._op_lock = asyncio.Lock()
        self._lan_busy = asyncio.Lock()
        self._lan_retry_after = 0.0
        self._lan_rediscover = False
        self._lan_address_source = "unresolved"
        self._cloud_only = bool(profile.get("entities", {}).get("lock", {}).get("cloud_motor_status_only"))
        self._normal_interval = self.update_interval
        self._fast_poll_until = 0.0
        self._cloud_failures = 0
        self.lan_status = "diagnostic_only" if self._cloud_only else "not_checked"
        self.last_command_status = "not_run"
        self.last_api_code: int | None = None
        self._motor_event = asyncio.Event()
        self._lan_wake = asyncio.Event()
        self._motor_source = None
        self.confirmation_source: str | None = None
        self.confirmation_ms: int | None = None
        self._motor_revision = 0
        self.motor_reports = 0
        self._motor_target: bool | None = None
        self._motor_baseline: bool | None = None
        self._last_event_ms = 0
        self._last_event_value: bool | None = None
        self._awaiting_snapshot = False
        self._snapshot_conflict = False
        self._late_candidate: str | None = None
        self.late_confirmation_report = 0
        self.locked_snapshot_uncertain = False
        self._command_started = 0.0
        self._issued_ms = 0
        self._feedback_sources: set[str] = set()
        self._profile = profile
        self._idle_timer: asyncio.TimerHandle | None = None
        self._listener_task: asyncio.Task | None = None
        self._gateway_status_listener = None
        self._gateway_status_retry_handle: asyncio.TimerHandle | None = None
        self._gateway_lan_status_task: asyncio.Task | None = None
        self._gateway_lan_status_start_handle: asyncio.TimerHandle | None = None
        self._gateway_lan_status_start_unsub = None
        self._gateway_lan_status_config: dict[str, Any] | None = None
        self._gateway_lan_status_failures = 0
        self._ble_advertisement_unsub = None
        self._last_ble_advertisement_signature: tuple | None = None
        self._last_ble_advertisement_log_at = 0.0
        self._cloud_check_payloads: dict[int, bytes] = {}
        self._last_cloud_refresh_at = 0.0

        # Build state dict from profile's state_map
        self.state: dict[str, Any] = {}
        self.raw_dps: dict[int, bytes] = {}
        for dp_str, mapping in profile.get("state_map", {}).items():
            key = mapping.get("key", "")
            if key and key != "_ignore" and key not in self.state:
                self.state[key] = None

        # Register push callback so DP reports update state in real-time
        self._session.set_dp_report_callback(self._process_dp_reports)

    @property
    def profile(self) -> dict:
        return self._profile

    @property
    def gateway_failures(self) -> int:
        return self._gateway_lan_status_failures

    @property
    def lan_address_source(self) -> str:
        return self._lan_address_source

    @property
    def awaiting_motor(self) -> bool:
        return (self._motor_target is not None
                and time.monotonic() - self._command_started <= MOTOR_FEEDBACK_WINDOW_SECONDS)

    def _track_cloud_motor(self, motor: bool, source: str) -> None:
        """Correlate late feedback before publishing it to the entity."""
        timestamped = source in ("shadow", "report_log")
        if self.awaiting_motor:
            self._feedback_sources.add(source)
        if motor or (timestamped and not (self.awaiting_motor and self._motor_target)):
            # After an unlock, old "locked" snapshots alone cannot re-secure
            # the door. Require a transition or a new dated motor report.
            self.locked_snapshot_uncertain = False
        if not self.awaiting_motor or self.last_command_status not in ("unconfirmed", "timeout"):
            return
        if motor is not self._motor_target:
            self._late_candidate = None
            if timestamped:
                self._motor_baseline = motor
            return
        if not timestamped:
            # Delayed snapshots need both a known opposite starting position
            # and two distinct reads. A repeated pre-command value never counts.
            if self._motor_baseline is not (not motor):
                return
            if self._late_candidate != source:
                self._late_candidate = source
                return
        self.late_confirmation_report = self.motor_reports
        self._confirm_motor(source)

    def _confirm_motor(self, source: str | None) -> None:
        self.confirmation_source = source
        self.confirmation_ms = round((time.monotonic() - self._command_started) * 1000)
        self.last_command_status = "confirmed"
        self._motor_target = None
        self.locked_snapshot_uncertain = False
        # A faster source may lead OpenAPI's cache. Wait for it to catch up
        # before accepting a reversal from an undated snapshot.
        self._awaiting_snapshot = self._cloud_only and source in ("shadow", "report_log", "mobile")

    def _process_dp_reports(self, dps: list[dict], *, source: str = "push") -> None:
        """Update state from DP reports using profile's state_map."""
        _LOGGER.debug("Processing %d DPs: %s", len(dps), [dp["id"] for dp in dps])
        state_map = self._profile.get("state_map", {})
        changed = False
        motor_report = False
        for dp in dps:
            if self._cloud_only and dp.get("id") == 47 and source not in ("openapi", "mobile", "shadow", "report_log"):
                continue
            if dp.get("id") == 71 and self._is_older_dp71_report(bytes(dp["raw"])):
                _LOGGER.debug("Ignoring older DP 71 status report for %s", self._entry.title)
                continue
            self.raw_dps[dp["id"]] = bytes(dp["raw"])
            dp_id_str = str(dp["id"])
            mapping = state_map.get(dp_id_str)
            if not mapping:
                continue
            key = mapping.get("key", "")
            parse_type = mapping.get("parse", "raw_byte")
            if not key or key == "_ignore" or parse_type == "ignore":
                continue
            if key == "motor_state":
                if bytes(dp["raw"]) not in (b"\x00", b"\x01"):
                    continue
                motor = bool(dp["raw"][0])
                if self._cloud_only and self._awaiting_snapshot and source in ("openapi", "mobile"):
                    if motor is not self.state.get("motor_state"):
                        self._snapshot_conflict = True
                        continue
                    if source == "openapi":
                        self._awaiting_snapshot = False
                self.motor_reports += 1
                motor_report = True
                if self._cloud_only:
                    self._track_cloud_motor(motor, source)
            new_val = parse_dp_value(dp["raw"], parse_type)
            if self.state.get(key) != new_val:
                if key == "motor_state":
                    self._motor_revision += 1
                    if self._cloud_only:
                        # Give a changed external position a prompt second read
                        # even when the previous poll was at the idle interval.
                        self._fast_poll_until = max(self._fast_poll_until, time.monotonic() + 8)
                    self._motor_source = source
                    self._motor_event.set()
                self.state[key] = new_val
                changed = True
        if changed or motor_report:
            self.async_set_updated_data(self.state)

    def _is_older_dp71_report(self, raw: bytes) -> bool:
        current = self.raw_dps.get(71)
        if not current:
            return False
        current_ts = self._dp71_timestamp(current)
        incoming_ts = self._dp71_timestamp(raw)
        return current_ts is not None and incoming_ts is not None and incoming_ts < current_ts

    @staticmethod
    def _dp71_timestamp(raw: bytes) -> int | None:
        if len(raw) < 17:
            return None
        timestamp = int.from_bytes(raw[13:17], "big")
        return timestamp or None

    def _reset_idle_timer(self) -> None:
        """Reset the idle disconnect timer. Call after every operation."""
        if self._idle_timer is not None:
            self._idle_timer.cancel()
        loop = self.hass.loop
        self._idle_timer = loop.call_later(
            IDLE_DISCONNECT_SECONDS, lambda: asyncio.ensure_future(self._idle_disconnect())
        )
        # Start background listener if not already running
        self._start_listener()

    def _start_listener(self) -> None:
        """Start background task that processes incoming BLE notifications."""
        if self._listener_task and not self._listener_task.done():
            return
        self._listener_task = self.hass.async_create_task(self._notification_listener())

    async def _notification_listener(self) -> None:
        """Periodically drain notification buffer while BLE is connected.

        This catches unsolicited DP pushes (auto-lock motor_state, physical
        lock/unlock events, etc.) that arrive between explicit operations.
        """
        _LOGGER.debug("Notification listener started")
        try:
            while self._session.is_connected:
                await asyncio.sleep(2.0)
                if not self._session.is_connected:
                    break
                # Only drain if no operation is in progress (don't steal their data)
                if self._op_lock.locked():
                    continue
                if self._session._notif_buf:
                    async with self._session._lock:
                        raw = list(self._session._notif_buf)
                        self._session._notif_buf.clear()
                    if raw:
                        from .ble_protocol import parse_frames
                        frames = parse_frames(self._session._keys, raw)
                        if frames:
                            _LOGGER.debug("Listener: %d frames from %d notifications", len(frames), len(raw))
                            self._session._dispatch_dp_reports(frames)
        except Exception as exc:
            _LOGGER.debug("Notification listener error: %s", exc)
        _LOGGER.debug("Notification listener stopped")

    async def async_stop(self) -> None:
        """Release long-lived tasks and callbacks before discarding the entry."""
        self._cancel_gateway_lan_status_start()
        self._cancel_gateway_status_listener_retry()
        if self._idle_timer is not None:
            self._idle_timer.cancel()
            self._idle_timer = None
        await self.async_stop_ble_advertisement_listener()
        await self.async_stop_gateway_lan_status_listener()
        await self.async_stop_gateway_status_listener()
        if self._listener_task is not None:
            self._listener_task.cancel()
            await asyncio.gather(self._listener_task, return_exceptions=True)
            self._listener_task = None
        await self._session.async_disconnect()

    async def _idle_disconnect(self) -> None:
        """Disconnect after idle timeout."""
        self._idle_timer = None
        if self._session.is_connected:
            _LOGGER.debug("Idle timeout (%ds), disconnecting BLE", IDLE_DISCONNECT_SECONDS)
            await self._session.async_disconnect()
        # Listener will exit on its own when is_connected becomes False

    async def _fetch_status(self) -> None:
        """Collect DP reports from the lock. Call while connected.

        CMD_DEVICE_STATUS returns 0 DPs on tested firmwares, so we rely on:
        - Battery trigger DP for devices that need it (SYD8811: DP 69 → DP 520)
        - Passive collect for auto-pushed DPs (H8 Pro pushes DP 8 after commands)
        - State restoration (RestoreEntity) for settings between restarts
        """
        battery_cfg = self._profile.get("entities", {}).get("battery_sensor")
        if battery_cfg:
            trigger_dp = battery_cfg.get("trigger_dp")
            trigger_hex = battery_cfg.get("trigger_payload")
            try:
                if trigger_dp and trigger_hex:
                    trigger_payload = bytes.fromhex(trigger_hex)
                    await self._session.async_send_dp_raw(trigger_dp, trigger_payload)
                # Collect any pushed DPs (triggered or auto-pushed after commands)
                extra = await self._session._collect(timeout=3.0)
                _LOGGER.debug("Status collect: %d frames", len(extra))
                self._session._dispatch_dp_reports(extra)
            except Exception as exc:
                _LOGGER.warning("Status fetch failed: %s", exc)

    async def async_one_shot_status(self) -> None:
        """Collect initial status without issuing an operation."""
        if self._cloud_only:
            self._fast_poll_until = time.monotonic() + 15
            await self.async_refresh()
            return
        async with self._op_lock:
            opened_connection = not self._session_ready()
            try:
                if not await self._session.async_connect_single_attempt():
                    _LOGGER.debug("One-shot status: lock not responding, skipping")
                    return
                await self._fetch_status()
            except Exception as exc:
                _LOGGER.debug("One-shot status failed: %s", exc)
            finally:
                if opened_connection:
                    await self._session.async_disconnect()
                elif self._session_ready():
                    self._reset_idle_timer()

    async def _async_update_data(self) -> dict[str, Any]:
        """Refresh status without letting cached LAN data override the authoritative source."""
        async with self._op_lock:
            if self._cloud_only:
                before = self.motor_reports
                self._snapshot_conflict = False
                await self._async_refresh_status_from_cloud()
                if (self.awaiting_motor or self.locked_snapshot_uncertain
                        or (self._awaiting_snapshot and self.motor_reports == before)):
                    await self._async_check_dated_motor()
                if (self.motor_reports == before and self._snapshot_conflict
                        and self.state.get("motor_state") is True
                        and time.monotonic() - self._command_started <= MOTOR_FEEDBACK_WINDOW_SECONDS):
                    # An older Locked snapshot cannot undo a recent verified
                    # unlock. Keep checking without treating a cache lag as
                    # a lost connection or counting it as a new confirmation.
                    self._update_cloud_interval()
                    return self.state
                if self.motor_reports == before:
                    self._cloud_failures += 1
                    if self._cloud_failures <= 3:
                        self._update_cloud_interval()
                    else:
                        self.update_interval = self._normal_interval
                    raise UpdateFailed("Tuya did not supply a current motor reading")
                self._cloud_failures = 0
                self._update_cloud_interval()
                return self.state
            opened_connection = False
            used_ble = False
            try:
                prefer_gateway_lan_status = self._gateway_lan_status_listener_enabled()
                if prefer_gateway_lan_status and await self._async_refresh_status_from_gateway_lan():
                    return self.state
                if self._lock_cfg().get("openapi_status_sync"):
                    if await self._async_refresh_status_from_cloud():
                        return self.state
                if not prefer_gateway_lan_status and await self._async_refresh_status_from_gateway_lan():
                    return self.state
                if not self._lock_cfg().get("openapi_status_sync") and await self._async_refresh_status_from_cloud():
                    return self.state
                opened_connection = not self._session_ready()
                await self._async_ensure_connected()
                used_ble = True
                await self._fetch_status()
            except UpdateFailed:
                _LOGGER.debug("Poll: BLE connect failed, returning stale state")
            except Exception as exc:
                _LOGGER.warning("Poll error: %s", _safe_exception_message(exc))
            finally:
                if opened_connection:
                    await self._session.async_disconnect()
                elif used_ble and self._session_ready():
                    self._reset_idle_timer()
        return self.state

    def _update_cloud_interval(self) -> None:
        """Poll quickly during handoffs, then return to the profile's idle interval."""
        if self._cloud_only:
            self.update_interval = (
                timedelta(seconds=2) if time.monotonic() < self._fast_poll_until
                else self._normal_interval
            )

    def _session_ready(self) -> bool:
        is_ready = getattr(self._session, "is_ready", None)
        if is_ready is not None:
            return bool(is_ready)
        return bool(getattr(self._session, "is_connected", False))

    async def _async_ensure_connected(self) -> None:
        if not self._session_ready():
            if getattr(self._session, "is_connected", False):
                await self._session.async_disconnect()
            if not await self._session.async_connect():
                raise UpdateFailed("BLE connection to lock failed")

    def _device_id_from_virtual_id(self) -> str:
        try:
            raw = bytes.fromhex(self._entry.data.get("virtual_id", ""))
        except ValueError:
            return ""
        try:
            return raw.rstrip(b"\x00").decode("ascii")
        except UnicodeDecodeError:
            return ""

    def _lock_cfg(self) -> dict:
        return self._profile.get("entities", {}).get("lock", {})

    def _gateway_control_preferred(self) -> bool:
        return self._lock_cfg().get("preferred_control") == "gateway"

    def _gateway_control_verify_seconds(self) -> float:
        value = self._lock_cfg().get("gateway_control_verify_seconds", 8)
        try:
            return max(float(value), 0.0)
        except (TypeError, ValueError):
            return 8.0

    def _gateway_control_fallback_on_unconfirmed(self) -> bool:
        return bool(self._lock_cfg().get("gateway_control_fallback_on_unconfirmed", True))

    def _gateway_control_verify_mobile_fallback(self) -> bool:
        return bool(self._lock_cfg().get("gateway_control_verify_mobile_fallback", False))

    def _gateway_status_listener_enabled(self) -> bool:
        return bool(self._lock_cfg().get("gateway_status_listener"))

    def _gateway_lan_status_listener_enabled(self) -> bool:
        return not self._cloud_only and bool(self._lock_cfg().get("gateway_lan_status_listener"))

    def _gateway_lan_status_poll_seconds(self) -> float:
        value = self._lock_cfg().get("gateway_lan_status_poll_seconds", 1.0)
        try:
            return max(float(value), 0.5)
        except (TypeError, ValueError):
            return 1.0

    def _gateway_lan_status_timeout_seconds(self) -> float:
        value = self._lock_cfg().get("gateway_lan_status_timeout_seconds", 1.0)
        try:
            return max(float(value), 0.25)
        except (TypeError, ValueError):
            return 1.0

    def _ble_advertisement_listener_enabled(self) -> bool:
        return bool(self._lock_cfg().get("ble_advertisement_listener"))

    async def async_start_ble_advertisement_listener(self) -> bool:
        """Log matching BLE advertisements so we can learn if they carry status."""
        if not self._ble_advertisement_listener_enabled():
            return False
        if self._ble_advertisement_unsub is not None:
            return True
        if not self._ble_device:
            _LOGGER.debug("BLE advertisement listener not started for %s: missing BLE device", self._entry.title)
            return False

        from homeassistant.components import bluetooth

        scanning_mode = getattr(bluetooth, "BluetoothScanningMode", None)
        if scanning_mode is None:
            _LOGGER.debug("BLE advertisement listener not started for %s: BluetoothScanningMode unavailable", self._entry.title)
            return False

        @callback
        def _async_ble_advertisement(service_info, change) -> None:
            self._handle_ble_advertisement(service_info, change)

        self._ble_advertisement_unsub = bluetooth.async_register_callback(
            self.hass,
            _async_ble_advertisement,
            {"address": self._ble_device.address},
            scanning_mode.ACTIVE,
        )
        _LOGGER.info("BLE advertisement listener started for %s", self._entry.title)
        return True

    async def async_stop_ble_advertisement_listener(self) -> None:
        """Stop the BLE advertisement listener if it is running."""
        unsub = self._ble_advertisement_unsub
        self._ble_advertisement_unsub = None
        if unsub is not None:
            unsub()

    def _handle_ble_advertisement(self, service_info, change) -> None:
        """Log changed BLE advertisements for later status decoding."""
        service_data = {
            str(key): bytes(value).hex()
            for key, value in sorted((getattr(service_info, "service_data", {}) or {}).items())
        }
        manufacturer_data = {
            int(key): bytes(value).hex()
            for key, value in sorted((getattr(service_info, "manufacturer_data", {}) or {}).items())
        }
        service_uuids = tuple(sorted(getattr(service_info, "service_uuids", ()) or ()))
        signature = (
            tuple(service_data.items()),
            tuple(manufacturer_data.items()),
            service_uuids,
        )
        now = time.monotonic()
        if signature == self._last_ble_advertisement_signature and now - self._last_ble_advertisement_log_at < 60:
            return

        self._last_ble_advertisement_signature = signature
        self._last_ble_advertisement_log_at = now
        _LOGGER.debug(
            "BLE advertisement for %s: change=%s address=%s rssi=%s name=%s service_data=%s manufacturer_data=%s service_uuids=%s",
            self._entry.title,
            change,
            getattr(service_info, "address", None),
            getattr(service_info, "rssi", None),
            getattr(service_info, "name", None),
            service_data,
            manufacturer_data,
            list(service_uuids),
        )

    async def async_start_gateway_status_listener(self) -> bool:
        """Start Tuya gateway/MQTT status sync when enabled by the profile."""
        if not self._gateway_status_listener_enabled():
            return False
        if self._gateway_status_listener is not None:
            return True

        credentials = self._cloud_credentials()
        if not credentials:
            _LOGGER.warning(
                "Cannot start Tuya gateway status listener for %s: cloud credentials are missing",
                self._entry.title,
            )
            return False

        device_id = self._device_id_from_virtual_id()
        if not device_id:
            _LOGGER.warning(
                "Cannot start Tuya gateway status listener for %s: device id is missing",
                self._entry.title,
            )
            return False

        from .tuya_gateway import TuyaGatewayStatusListener

        listener = TuyaGatewayStatusListener(
            self.hass,
            self._entry,
            self._profile,
            device_id,
            self._process_dp_reports,
            credentials=credentials,
        )
        try:
            started = await listener.async_start()
        except Exception as exc:
            _LOGGER.warning(
                "Tuya gateway status listener failed to start for %s: %s",
                self._entry.title,
                _safe_exception_message(exc),
            )
            self._schedule_gateway_status_listener_retry()
            return False
        if not started:
            if getattr(listener, "retryable", True):
                self._schedule_gateway_status_listener_retry()
            else:
                self._cancel_gateway_status_listener_retry()
            return False
        self._cancel_gateway_status_listener_retry()
        self._gateway_status_listener = listener
        return True

    async def async_stop_gateway_status_listener(self) -> None:
        """Stop the Tuya gateway/MQTT status listener if it is running."""
        self._cancel_gateway_status_listener_retry()
        listener = self._gateway_status_listener
        self._gateway_status_listener = None
        if listener is not None:
            await listener.async_stop()

    def _schedule_gateway_status_listener_retry(self) -> None:
        handle = self._gateway_status_retry_handle
        if handle is not None and not handle.cancelled():
            return
        _LOGGER.debug(
            "Retrying Tuya gateway status listener for %s in %s seconds",
            self._entry.title,
            GATEWAY_STATUS_RETRY_SECONDS,
        )
        self._gateway_status_retry_handle = self.hass.loop.call_later(
            GATEWAY_STATUS_RETRY_SECONDS,
            self._run_gateway_status_listener_retry,
        )

    def _run_gateway_status_listener_retry(self) -> None:
        self._gateway_status_retry_handle = None
        self.hass.async_create_task(self.async_start_gateway_status_listener())

    def _cancel_gateway_status_listener_retry(self) -> None:
        handle = self._gateway_status_retry_handle
        self._gateway_status_retry_handle = None
        if handle is not None:
            handle.cancel()

    async def async_start_gateway_lan_status_listener(self) -> bool:
        """Start fast local gateway status sync when enabled by the profile."""
        if not self._gateway_lan_status_listener_enabled():
            return False
        if self._gateway_lan_status_task and not self._gateway_lan_status_task.done():
            return True
        self._schedule_gateway_lan_status_start()
        return True

    async def async_stop_gateway_lan_status_listener(self) -> None:
        """Stop the local gateway status loop if it is running."""
        self._cancel_gateway_lan_status_start()
        task = self._gateway_lan_status_task
        self._gateway_lan_status_task = None
        if task is None:
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    def _schedule_gateway_lan_status_start(self) -> None:
        """Start the long-running LAN loop after HA startup has completed."""
        if self._gateway_lan_status_start_handle is not None or self._gateway_lan_status_start_unsub is not None:
            return

        if bool(getattr(self.hass, "is_running", False)):
            self._start_gateway_lan_status_task()
            return

        try:
            from homeassistant.const import EVENT_HOMEASSISTANT_STARTED

            self._gateway_lan_status_start_unsub = self.hass.bus.async_listen_once(
                EVENT_HOMEASSISTANT_STARTED,
                self._handle_gateway_lan_status_start_event,
            )
            _LOGGER.debug("Tuya gateway LAN status listener for %s queued until HA is started", self._entry.title)
        except Exception:
            self._gateway_lan_status_start_handle = self.hass.loop.call_later(
                GATEWAY_LAN_STATUS_FALLBACK_START_DELAY_SECONDS,
                self._start_gateway_lan_status_task,
            )
            _LOGGER.debug(
                "Tuya gateway LAN status listener for %s queued with fallback delay",
                self._entry.title,
            )

    @callback
    def _handle_gateway_lan_status_start_event(self, _event) -> None:
        self._gateway_lan_status_start_unsub = None
        self._start_gateway_lan_status_task()

    def _start_gateway_lan_status_task(self) -> None:
        self._gateway_lan_status_start_handle = None
        if self._gateway_lan_status_task and not self._gateway_lan_status_task.done():
            return
        self._gateway_lan_status_task = self._entry.async_create_background_task(
            self.hass, self._gateway_lan_status_loop(), "tuya_ble_lock_gateway_lan_listener"
        )
        _LOGGER.info("Tuya gateway LAN status listener started for %s", self._entry.title)

    def _cancel_gateway_lan_status_start(self) -> None:
        handle = self._gateway_lan_status_start_handle
        self._gateway_lan_status_start_handle = None
        if handle is not None:
            handle.cancel()
        unsub = self._gateway_lan_status_start_unsub
        self._gateway_lan_status_start_unsub = None
        if unsub is not None:
            unsub()

    async def _gateway_lan_status_loop(self) -> None:
        poll_seconds = self._gateway_lan_status_poll_seconds()
        while True:
            try:
                refreshed = await self._async_refresh_status_from_gateway_lan()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                refreshed = False
                _LOGGER.debug(
                    "Tuya gateway LAN status iteration failed for %s: %s",
                    self._entry.title,
                    exc,
                )
            sleep_seconds = (
                poll_seconds
                if refreshed or self._gateway_lan_status_config
                else GATEWAY_LAN_STATUS_RESOLVE_RETRY_SECONDS
            )
            try:
                await asyncio.wait_for(self._lan_wake.wait(), timeout=sleep_seconds)
            except TimeoutError:
                pass
            self._lan_wake.clear()

    def _gateway_lan_status_read_timeout_seconds(self, config: dict[str, Any]) -> float:
        value = self._lock_cfg().get("gateway_lan_status_read_timeout_seconds")
        if value is not None:
            try:
                return max(float(value), 0.1)
            except (TypeError, ValueError):
                pass
        try:
            transport_timeout = float(config.get("timeout", 1.0))
        except (TypeError, ValueError):
            transport_timeout = 1.0
        return max(transport_timeout + 1.0, 2.0)

    async def _async_refresh_status_from_gateway_lan(self) -> bool:
        # The coordinator poll and fast listener must not compete for a gateway socket.
        if not self._gateway_lan_status_listener_enabled() or self._lan_busy.locked():
            return False
        checking = self.last_command_status == "awaiting_confirmation"
        if time.monotonic() < self._lan_retry_after and not (
            checking and self.lan_status == "online_no_status"
        ):
            return False
        async with self._lan_busy:
            try:
                return await self._async_read_lan_once()
            except Exception as exc:
                self._lan_failure("read_error")
                _LOGGER.debug("Gateway status read failed (%s)", type(exc).__name__)
                return False

    def _lan_failure(self, reason: str) -> None:
        self.lan_status = reason
        self._gateway_lan_status_failures += 1
        if self._gateway_lan_status_failures >= 3 or self._gateway_lan_status_config is None:
            self._gateway_lan_status_config = None
            self._lan_rediscover = True
            self._lan_retry_after = time.monotonic() + GATEWAY_LAN_STATUS_RESOLVE_RETRY_SECONDS

    async def _async_read_lan_once(self) -> bool:
        source_dps = self._status_sync_dps()
        if not source_dps:
            return False

        config = await self._async_get_gateway_lan_status_config()
        if not config:
            self._lan_failure("unresolved")
            return False

        result = await asyncio.wait_for(
            self.hass.async_add_executor_job(self._read_gateway_lan_status, config, source_dps),
            timeout=self._gateway_lan_status_read_timeout_seconds(config),
        )
        reports = result.get("dps") if isinstance(result, dict) else None
        if not reports:
            if isinstance(result, dict) and result.get("child_online") is not None:
                # A valid child list does not guarantee a current bolt position.
                self.lan_status = "online_no_status" if result["child_online"] else "child_offline"
                self._gateway_lan_status_failures = 0
                self._lan_retry_after = time.monotonic() + 10
            else:
                self._lan_failure("no_status")
            return False

        self.lan_status = "status_received"
        self._gateway_lan_status_failures = 0
        self._process_dp_reports(reports, source="lan")
        _LOGGER.debug(
            "Refreshed LAN gateway status for %s from cid=%s: %s",
            self._entry.title,
            result.get("cid"),
            [dp["id"] for dp in reports],
        )
        return True

    async def _async_get_gateway_lan_status_config(self) -> dict[str, Any] | None:
        if self._gateway_lan_status_config:
            return self._gateway_lan_status_config

        config = await self._async_resolve_gateway_lan_status_config()
        if config:
            self._gateway_lan_status_config = config
        return config

    async def _async_resolve_gateway_lan_status_config(self) -> dict[str, Any] | None:
        credentials = self._cloud_credentials()
        if not credentials:
            _LOGGER.debug(
                "Cannot resolve Tuya gateway LAN status for %s: cloud credentials are missing",
                self._entry.title,
            )
            return None

        device_id = self._device_id_from_virtual_id()
        if not device_id:
            _LOGGER.debug("Cannot resolve Tuya gateway LAN status for %s: device id is missing", self._entry.title)
            return None

        from .tuya_lan_probe import (
            _async_fetch_mobile_inventory,
            child_cid_candidates,
            extract_lan_details,
            select_gateway_candidate,
        )

        login, devices = await _async_fetch_mobile_inventory(self.hass, credentials)
        if not login.get("success"):
            _LOGGER.debug("Cannot resolve Tuya gateway LAN status for %s: Tuya login failed", self._entry.title)
            return None

        lock_device = next(
            (device for device in devices if extract_lan_details(device)["device_id"] == device_id),
            None,
        )
        lock_cfg = self._lock_cfg()
        gateway_device = select_gateway_candidate(
            device_id,
            devices,
            explicit_gateway_id=self._entry.options.get(CONF_GATEWAY_ID),
        )
        lock_details = extract_lan_details(lock_device)
        gateway_details = extract_lan_details(gateway_device)

        gateway_id = gateway_details["device_id"]
        local_key = gateway_details["local_key"] or lock_details["local_key"]
        if not gateway_id or not local_key:
            return None

        # A saved address is a hint. After failures, search for the same ID,
        # even when DHCP has reassigned the old address to another device.
        host = self._entry.options.get(CONF_GATEWAY_HOST) or gateway_details["host"]
        if not is_lan_host(host):
            host = ""
        discovered = ""
        if self._lan_rediscover or not host:
            discovered = await self.hass.async_add_executor_job(find_gateway_host, gateway_id)
            host = discovered or host
        if not host:
            return None
        self._lan_address_source = "discovery" if host == discovered else (
            "options" if self._entry.options.get(CONF_GATEWAY_HOST) else "metadata"
        )
        self._lan_rediscover = False
        child_cids = child_cid_candidates(
            device_id,
            explicit_child_cid=str(lock_cfg.get("gateway_child_cid") or ""),
            device_uuid=str(self._entry.data.get("device_uuid", "")),
            node_id=lock_details["node_id"],
        )

        _LOGGER.debug("Resolved local gateway for %s", self._entry.title)
        return {
            "gateway_id": gateway_id,
            "host": host,
            "local_key": local_key,
            "child_id": device_id,
            "child_cids": child_cids,
            "version": float(lock_cfg.get("gateway_lan_protocol_version", 3.4)),
            "timeout": self._gateway_lan_status_timeout_seconds(),
        }

    def _read_gateway_lan_status(self, config: dict[str, Any], source_dps: tuple[int, ...]) -> dict[str, Any]:
        import tinytuya

        from .tuya_lan_probe import read_tinytuya_gateway_status

        return read_tinytuya_gateway_status(
            tinytuya,
            gateway_id=config["gateway_id"],
            host=config["host"],
            local_key=config["local_key"],
            child_id=config["child_id"],
            child_cids=tuple(config.get("child_cids") or ()),
            status_dps=source_dps,
            version=float(config.get("version", 3.4)),
            timeout=float(config.get("timeout", 1.0)),
        )

    def _status_sync_dps(self) -> tuple[int, ...]:
        value = self._profile.get("status_sync_dps", ())
        if isinstance(value, int):
            return (value,)
        result: list[int] = []
        for dp_id in value:
            try:
                result.append(int(dp_id))
            except (TypeError, ValueError):
                continue
        return tuple(dict.fromkeys(result))

    def _gateway_status_code_map(self) -> dict[str, int]:
        code_map = self._lock_cfg().get("gateway_status_code_map", {})
        if not isinstance(code_map, dict):
            return {}
        result: dict[str, int] = {}
        for code, dp_id in code_map.items():
            try:
                result[str(code)] = int(dp_id)
            except (TypeError, ValueError):
                continue
        return result

    @staticmethod
    def _normalize_check_code(value: bytes | str | None) -> bytes | None:
        if value is None:
            return None
        if isinstance(value, str):
            value = value.encode("ascii", errors="ignore")
        else:
            value = bytes(value)
        value = (value + b"\x00" * 8)[:8]
        if not value.strip(b"\x00"):
            return None
        return value

    @staticmethod
    def _extract_check_code_from_dp(raw: bytes) -> bytes | None:
        """Extract the 8-byte ASCII check code from a DP 71/73-style payload."""
        if len(raw) < 12:
            return None
        candidate = raw[4:12]
        if all(0x20 <= b <= 0x7E for b in candidate):
            return candidate
        return None

    def _configured_check_code(self) -> bytes | None:
        return self._normalize_check_code(self._lock_cfg().get("check_code"))

    def _runtime_check_code(self) -> bytes | None:
        source_dps = self._lock_cfg().get("check_code_dp", DEFAULT_CHECK_CODE_SOURCE_DPS)
        if isinstance(source_dps, int):
            source_dps = [source_dps]
        for dp_id in source_dps:
            try:
                raw = self.raw_dps.get(int(dp_id))
            except (TypeError, ValueError):
                continue
            if not raw:
                continue
            candidate = self._extract_check_code_from_dp(raw)
            if candidate:
                return candidate
        return None

    def _get_check_code(self) -> bytes:
        return (
            self._runtime_check_code()
            or self._configured_check_code()
            or DEFAULT_CHECK_CODE
        )

    def _cloud_refresh_interval_seconds(self) -> float:
        value = self._lock_cfg().get("cloud_refresh_interval_seconds", 300)
        try:
            return max(float(value), 0.0)
        except (TypeError, ValueError):
            return 300.0

    def _cloud_credentials(self) -> dict[str, Any] | None:
        """Return Tuya cloud credentials from options, falling back to data.

        Older or repaired entries can have an empty options object.  Newer
        reconfigure flows mirror the credentials into data so cloud sync still
        works when options are not exposed or preserved by Home Assistant.
        """
        options = self._entry.options or {}
        data = self._entry.data or {}
        credentials = {
            CONF_TUYA_EMAIL: options.get(CONF_TUYA_EMAIL) or data.get(CONF_TUYA_EMAIL),
            CONF_TUYA_PASSWORD: options.get(CONF_TUYA_PASSWORD) or data.get(CONF_TUYA_PASSWORD),
            CONF_TUYA_COUNTRY: options.get(CONF_TUYA_COUNTRY) or data.get(CONF_TUYA_COUNTRY),
            CONF_TUYA_REGION: options.get(CONF_TUYA_REGION) or data.get(CONF_TUYA_REGION),
        }
        required = (
            CONF_TUYA_EMAIL,
            CONF_TUYA_PASSWORD,
            CONF_TUYA_COUNTRY,
            CONF_TUYA_REGION,
        )
        if not all(credentials[key] for key in required):
            return None
        access_id = options.get(CONF_TUYA_ACCESS_ID) or data.get(CONF_TUYA_ACCESS_ID)
        access_secret = options.get(CONF_TUYA_ACCESS_SECRET) or data.get(CONF_TUYA_ACCESS_SECRET)
        if access_id and access_secret:
            credentials[CONF_TUYA_ACCESS_ID] = access_id
            credentials[CONF_TUYA_ACCESS_SECRET] = access_secret
        return credentials

    async def _async_refresh_check_code_from_cloud(self, *, force: bool = False) -> None:
        """Fetch the latest rotating check code from Tuya cloud when available."""
        if not force and self._cloud_check_payloads:
            elapsed = time.monotonic() - self._last_cloud_refresh_at
            if elapsed < self._cloud_refresh_interval_seconds():
                return

        credentials = self._cloud_credentials()
        if not credentials:
            if force:
                _LOGGER.warning(
                    "Cannot refresh Tuya cloud check code for %s: cloud credentials are missing",
                    self._entry.title,
                )
            return

        device_id = self._device_id_from_virtual_id()
        if not device_id:
            if force:
                _LOGGER.warning(
                    "Cannot refresh Tuya cloud check code for %s: device id is missing",
                    self._entry.title,
                )
            return

        source_dps = self._lock_cfg().get("check_code_dp", DEFAULT_CHECK_CODE_SOURCE_DPS)
        if isinstance(source_dps, int):
            source_dps = {int(source_dps)}
        else:
            source_dps = {int(dp_id) for dp_id in source_dps}
        if self._lock_cfg().get("pair_central_dp70"):
            source_dps.add(70)
        source_dps = tuple(sorted(source_dps))

        try:
            cloud_bundle = await async_fetch_cloud_lock_bundle(
                self.hass,
                email=credentials[CONF_TUYA_EMAIL],
                password=credentials[CONF_TUYA_PASSWORD],
                country_code=credentials[CONF_TUYA_COUNTRY],
                region=credentials[CONF_TUYA_REGION],
                device_id=device_id,
                source_dps=source_dps,
            )
        except Exception as exc:
            if force:
                _LOGGER.warning(
                    "Cloud check-code refresh failed for %s: %s",
                    self._entry.title,
                    _safe_exception_message(exc),
                )
            else:
                _LOGGER.debug(
                    "Cloud check-code refresh failed for %s: %s",
                    self._entry.title,
                    _safe_exception_message(exc),
                )
            return

        cloud_dps = cloud_bundle["raw_dps"]
        if cloud_dps:
            _LOGGER.debug(
                "Refreshed cloud check-code DPs for %s: %s",
                self._entry.title,
                sorted(cloud_dps),
            )
            self._cloud_check_payloads.update(cloud_dps)
            self.raw_dps.update(cloud_dps)
            self._last_cloud_refresh_at = time.monotonic()


    async def _async_refresh_status_from_cloud(self) -> bool:
        source_dps = self._status_sync_dps()
        if not source_dps:
            return False
        before = self.motor_reports
        if await self._async_refresh_status_from_openapi(source_dps) and (
            not self._cloud_only or self.motor_reports != before
        ):
            return True
        return await self._async_refresh_status_from_mobile_cloud(source_dps)

    async def _async_refresh_status_from_mobile_cloud(self, source_dps: tuple[int, ...]) -> bool:
        credentials = self._cloud_credentials()
        if not credentials:
            return False
        device_id = self._device_id_from_virtual_id()
        if not device_id:
            return False
        try:
            cloud_bundle = await async_fetch_cloud_lock_bundle(
                self.hass,
                email=credentials[CONF_TUYA_EMAIL],
                password=credentials[CONF_TUYA_PASSWORD],
                country_code=credentials[CONF_TUYA_COUNTRY],
                region=credentials[CONF_TUYA_REGION],
                device_id=device_id,
                source_dps=source_dps,
            )
        except Exception as exc:
            _LOGGER.debug(
                "Mobile cloud status refresh failed for %s: %s",
                self._entry.title,
                _safe_exception_message(exc),
            )
            return False

        cloud_dps = cloud_bundle["raw_dps"]
        if not cloud_dps:
            return False

        self._process_dp_reports(
            [{"id": dp_id, "raw": raw} for dp_id, raw in sorted(cloud_dps.items())],
            source="mobile",
        )
        _LOGGER.debug(
            "Refreshed mobile cloud status DPs for %s: %s",
            self._entry.title,
            sorted(cloud_dps),
        )
        return True

    async def _async_refresh_status_from_openapi(self, source_dps: tuple[int, ...]) -> bool:
        if not self._lock_cfg().get("openapi_status_sync"):
            return False
        credentials = self._cloud_credentials()
        if not credentials:
            return False
        access_id = credentials.get(CONF_TUYA_ACCESS_ID)
        access_secret = credentials.get(CONF_TUYA_ACCESS_SECRET)
        if not access_id or not access_secret:
            return False
        device_id = self._device_id_from_virtual_id()
        if not device_id:
            return False

        try:
            status_bundle = await async_fetch_openapi_status_bundle(
                self.hass,
                region=credentials[CONF_TUYA_REGION],
                access_id=access_id,
                access_secret=access_secret,
                device_id=device_id,
                status_code_map=self._gateway_status_code_map(),
                source_dps=source_dps,
            )
        except Exception as exc:
            _LOGGER.debug(
                "OpenAPI status refresh failed for %s: %s",
                self._entry.title,
                _safe_exception_message(exc),
            )
            return False

        raw_dps = status_bundle["raw_dps"]
        _LOGGER.debug(
            "OpenAPI status for %s: codes=%s mapped=%s",
            self._entry.title,
            [code for code, _ in status_bundle.get("status_summary", [])],
            sorted(raw_dps),
        )
        if not raw_dps:
            return False

        self._process_dp_reports(
            [{"id": dp_id, "raw": raw} for dp_id, raw in sorted(raw_dps.items())],
            source="openapi",
        )
        return True

    def _cloud_check_payload(self) -> bytes | None:
        payload = self._cloud_check_payloads.get(71)
        if not payload or len(payload) != 19:
            return None
        return payload

    def _cloud_dp70_payload(self) -> bytes | None:
        payload = self._cloud_check_payloads.get(70)
        if not payload:
            return None
        return payload

    @staticmethod
    def _swap_response_ids_to_command(payload: bytes) -> bytes:
        """Convert Tuya lock response-style payloads into command-style payloads.

        Tuya cloud stores the latest device-side response for DP70/71/73, where the
        first 4 bytes are:
          response: [peripheral_id][central_id]
          command:  [central_id][peripheral_id]
        """
        if len(payload) < 4:
            return payload
        return payload[2:4] + payload[0:2] + payload[4:]

    def _build_dp70_pair_payload(self) -> bytes | None:
        """Build a DP70 add-central payload from the current cloud DP71 identity.

        Tuya's accessory lock flow requires DP70 pairing before DP71 unlock/lock.
        We derive the central ID and random from the current cloud DP71 payload:

          DP71: [central_id:2][peripheral_id:2][random:8][action:1][ts:4][method:1][info:1]

        Then we send DP70 add using the documented initial initiator identity:

          DP70: [ffff][peripheral_id][0000000000000000][00 add][central_id][random]
        """
        cloud_dp70 = self._cloud_dp70_payload()
        if cloud_dp70:
            if len(cloud_dp70) == 16:
                # Cloud stores the device response: [peripheral][central][random][action][pair_id][return]
                peripheral_id = cloud_dp70[0:2]
                central_id = cloud_dp70[2:4]
                random_number = cloud_dp70[4:12]
                action = cloud_dp70[12:13]
                pair_central_id = cloud_dp70[13:15]
                pair_random = b"\x00" * 8
                return central_id + peripheral_id + random_number + action + pair_central_id + pair_random
            return self._swap_response_ids_to_command(cloud_dp70)

        cloud_payload = self._cloud_check_payload()
        if not cloud_payload or len(cloud_payload) < 12:
            return None

        central_id = cloud_payload[0:2]
        peripheral_id = cloud_payload[2:4]
        random_number = cloud_payload[4:12]

        initiator_id = b"\xff\xff"
        initiator_random = b"\x00" * 8
        action_add = b"\x00"
        return initiator_id + peripheral_id + initiator_random + action_add + central_id + random_number

    async def _async_pair_central_from_cloud(self) -> None:
        """Best-effort DP70 add before DP71 commands for profiles that need it."""
        if not self._lock_cfg().get("pair_central_dp70"):
            return

        pair_payload = self._build_dp70_pair_payload()
        if not pair_payload:
            return

        _LOGGER.debug("Sending DP70 pair/add payload (%d bytes)", len(pair_payload))
        try:
            dp = await self._session.async_send_dp_raw(70, pair_payload)
        except Exception as exc:
            _LOGGER.warning("DP70 pair/add failed: %s", exc)
            return

        if not dp:
            _LOGGER.warning("DP70 pair/add returned no matching response")
            return

        raw = bytes(dp["raw"])
        return_code = raw[-1] if raw else None
        _LOGGER.debug("DP70 pair/add response code: %s", return_code)

    def _gateway_failure(self, reason: str) -> bool:
        """A missing response is not evidence that a command was never delivered."""
        self.last_command_status = reason
        if not self._gateway_control_fallback_on_unconfirmed():
            raise UpdateFailed(f"Tuya gateway command failed ({reason}). No automatic retry.")
        _LOGGER.warning("Gateway command failed (%s)", reason)
        return False

    async def _async_send_gateway_lock_action(self, *, action_unlock: bool) -> bool:
        """Send a single operation and require a separate confirmation."""
        self._motor_target = None
        self._late_candidate = None
        self._feedback_sources.clear()
        self.last_api_code = None
        self.confirmation_source = None
        self.confirmation_ms = None
        credentials = self._cloud_credentials()
        device_id = self._device_id_from_virtual_id()
        if not credentials or not device_id:
            return self._gateway_failure("missing_configuration")

        self.last_command_status = "pending"
        self._command_started = time.monotonic()
        if self._cloud_only:
            self._fast_poll_until = self._command_started + 90
            self._update_cloud_interval()
        self._issued_ms = time.time_ns() // 1_000_000
        self._motor_baseline = self.state.get("motor_state")
        if self._cloud_only:
            self._awaiting_snapshot = False
            if action_unlock:
                self.locked_snapshot_uncertain = True
        self._motor_event.clear()
        motor_revision = self._motor_revision
        access_id = credentials.get(CONF_TUYA_ACCESS_ID)
        access_secret = credentials.get(CONF_TUYA_ACCESS_SECRET)
        if access_id and access_secret:
            try:
                result = await async_operate_openapi_door(
                    self.hass,
                    region=credentials[CONF_TUYA_REGION],
                    access_id=access_id,
                    access_secret=access_secret,
                    device_id=device_id,
                    open_door=action_unlock,
                )
            except Exception as exc:
                _LOGGER.warning("Tuya door operation failed (%s)", type(exc).__name__)
                return self._gateway_failure("transport_error")

            if not isinstance(result, dict) or result.get("success") is not True:
                code = result.get("code") if isinstance(result, dict) else None
                if isinstance(code, (str, int)) and re.fullmatch(r"[0-9]{1,8}", str(code)):
                    self.last_api_code = int(code)
                return self._gateway_failure("api_rejected")
            if result.get("result") is not True:
                reason = "operation_rejected" if result.get("result") is False else "invalid_response"
                return self._gateway_failure(reason)
            return await self._async_verify_gateway_command(action_unlock, motor_revision)

        unlock_dp = self._get_unlock_dp()
        payload = self._build_unlock_payload(action_unlock=action_unlock)
        try:
            from .tuya_cloud import async_publish_cloud_lock_dp

            result = await async_publish_cloud_lock_dp(
                self.hass,
                email=credentials[CONF_TUYA_EMAIL],
                password=credentials[CONF_TUYA_PASSWORD],
                country_code=credentials[CONF_TUYA_COUNTRY],
                region=credentials[CONF_TUYA_REGION],
                device_id=device_id,
                dp_id=unlock_dp,
                payload=payload,
            )
        except Exception as exc:
            _LOGGER.warning("Tuya mobile operation failed (%s)", type(exc).__name__)
            return self._gateway_failure("transport_error")

        if not isinstance(result, dict) or result.get("success") is not True:
            return self._gateway_failure("api_rejected")
        if result.get("result") is False:
            return self._gateway_failure("operation_rejected")
        return await self._async_verify_gateway_command(action_unlock, motor_revision)

    async def _async_read_dated_motor(self, source: str) -> bool | None:
        """Use an authenticated event only if it was reported after this request."""
        from . import tuya_cloud

        args = self.hass, self._cloud_credentials(), self._device_id_from_virtual_id()
        if source == "shadow":
            report = await tuya_cloud.async_read_motor_property(*args)
        else:
            report = await tuya_cloud.async_read_motor_log(*args, self._issued_ms)
        if report is None:
            return None
        when, motor = report
        if max(self._issued_ms, self._last_event_ms) < when <= time.time_ns() // 1_000_000:
            self._last_event_ms = when
            self._last_event_value = motor
            self._process_dp_reports([{"id": 47, "raw": bytes([motor])}], source=source)
            # A fresh event may repeat the current value (e.g. user tapped
            # again after the previous operation). It has its own timestamp.
            if self.awaiting_motor and motor is self._motor_target:
                self._motor_source = source
                self._motor_event.set()
            return True
        return False

    async def _async_check_dated_motor(self) -> None:
        for source in ("shadow", "report_log"):
            try:
                async with asyncio.timeout(1.5):
                    if await self._async_read_dated_motor(source) and not self.awaiting_motor:
                        return
            except Exception as exc:
                _LOGGER.debug("Delayed motor check from %s failed (%s)", source, type(exc).__name__)

    async def _async_watch_motor(self, source: str, dps: tuple[int, ...]) -> None:
        """Read independently so a slow server never stalls faster motor feedback."""
        delays = {"mobile": (0.25, 2, 4, 5), "shadow": (0.7, 2, 5),
                  "report_log": (2, 6), "openapi": (0,) + (1,) * 14}
        if self._cloud_only:
            # Dated reports can arrive after the ordinary status already
            # matches. Keep reading them throughout the foreground timeout.
            delays["shadow"] = (0.35,) + (1,) * 15
            delays["openapi"] = (0, 1, 2, 3, 3, 3)
        for delay in delays[source]:
            if delay:
                await asyncio.sleep(delay)
            try:
                if source == "mobile":
                    await self._async_refresh_status_from_mobile_cloud(dps)
                elif source == "openapi":
                    await self._async_refresh_status_from_openapi(dps)
                else:
                    found = await self._async_read_dated_motor(source)
                    if source == "shadow" and (found is None or (not found and not self._cloud_only)):
                        return
            except Exception as exc:
                _LOGGER.debug("Motor check from %s failed (%s)", source, type(exc).__name__)

    async def _async_wait_for_motor(self, action_unlock: bool, revision: int, dps: tuple[int, ...]) -> bool:
        """Only accept a transition during this operation, never a repeated snapshot."""
        def matches():
            if self.state.get("motor_state") is not action_unlock:
                return False
            if self._cloud_only:
                if self._last_event_ms > self._issued_ms and self._last_event_value is action_unlock:
                    return True
                return self._motor_revision > revision and self._motor_baseline is (not action_unlock)
            return self._motor_revision > revision

        if matches():
            return True
        if not self._cloud_only:
            self._lan_wake.set()
        timeout = self._gateway_control_verify_seconds()
        if timeout == 0:
            await self._async_refresh_status_from_openapi(dps)
            return matches()
        sources = []
        if self._lock_cfg().get("openapi_status_sync"):
            sources.extend(("openapi", "shadow"))
            if self._cloud_only:
                sources.append("report_log")
        if self._gateway_control_verify_mobile_fallback():
            sources.append("mobile")
        workers = [asyncio.create_task(self._async_watch_motor(source, dps)) for source in sources]
        try:
            async with asyncio.timeout(timeout):
                while not matches():
                    self._motor_event.clear()
                    await self._motor_event.wait()
        except TimeoutError:
            return False
        finally:
            # No delayed poll may confirm another command or overwrite newer data.
            for worker in workers:
                worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
        return matches()

    async def _async_verify_gateway_command(self, action_unlock: bool, motor_revision: int) -> bool:
        """An acknowledgement is required before validating physical feedback."""
        self.last_command_status = "awaiting_confirmation"
        source_dps = self._status_sync_dps()
        if self._lock_cfg().get("motor_state_unlock_requires_command", False):
            if self._cloud_only:
                self._motor_target = action_unlock
            if not await self._async_wait_for_motor(action_unlock, motor_revision, source_dps):
                return self._gateway_failure("unconfirmed")
            self.confirmation_source = self._motor_source
        else:
            deadline = time.monotonic() + self._gateway_control_verify_seconds()
            while True:
                refreshed = await self._async_refresh_status_from_openapi(source_dps)
                if refreshed and self._command_target_matches_state(action_unlock=action_unlock) is True:
                    break
                if time.monotonic() >= deadline:
                    if self._gateway_control_verify_mobile_fallback():
                        refreshed = await self._async_refresh_status_from_mobile_cloud(source_dps)
                        if refreshed and self._command_target_matches_state(action_unlock=action_unlock) is True:
                            break
                    return self._gateway_failure("unconfirmed")
                await asyncio.sleep(min(1.0, max(0.0, deadline - time.monotonic())))

        self._confirm_motor(self.confirmation_source)
        self.async_set_updated_data(self.state)
        return True

    def _command_target_matches_state(self, *, action_unlock: bool) -> bool | None:
        motor_state = self.state.get("motor_state")
        if motor_state is not None and self._lock_cfg().get("motor_state_true_is_unlocked"):
            return bool(motor_state) is action_unlock

        lock_state = self.state.get("lock_state")
        if lock_state is not None and self._lock_cfg().get("lock_state_reflects_lock_state", True):
            return bool(lock_state) is (not action_unlock)

        auto_lock = self.state.get("auto_lock")
        if auto_lock is not None and self._lock_cfg().get("auto_lock_reflects_lock_state", True):
            return bool(auto_lock) is (not action_unlock)

        return None

    def _get_payload_version(self) -> int:
        value = self._lock_cfg().get("payload_version", 1)
        try:
            return int(value) & 0xFFFF
        except (TypeError, ValueError):
            return 1

    def _get_member_id(self) -> int:
        value = self._lock_cfg().get("member_id", 0xFFFF)
        try:
            if isinstance(value, str):
                return int(value, 0) & 0xFFFF
            return int(value) & 0xFFFF
        except (TypeError, ValueError):
            return 0xFFFF

    def _build_unlock_payload(self, action_unlock: bool) -> bytes:
        """Build unlock/lock DP RAW payload.

        Format (19 bytes, standard Tuya BLE lock):
          [00 01]       version (2B)
          [ff ff]       member_id (2B, 0xFFFF = admin)
          [8B ASCII]    check code
          [01/00]       action: 01=unlock, 00=lock
          [4B BE]       Unix timestamp
          [00 00]       padding
        """
        if self._lock_cfg().get("use_cloud_check_payload"):
            cloud_payload = self._cloud_check_payload()
            if cloud_payload:
                payload = bytearray(self._swap_response_ids_to_command(cloud_payload))
                payload[12] = 0x01 if action_unlock else 0x00
                return bytes(payload)

        code = self._get_check_code()
        ts = int(time.time())
        payload = struct.pack(">HH", self._get_payload_version(), self._get_member_id())
        payload += code
        payload += bytes([0x01 if action_unlock else 0x00])
        payload += struct.pack(">I", ts)
        payload += b"\x00\x00"
        return payload

    def _get_unlock_dp(self) -> int:
        """Get the unlock DP ID from profile."""
        return self._lock_cfg().get("unlock_dp", 71)

    def _dp_result_code(self, dp_id: int) -> int | None:
        raw = self.raw_dps.get(dp_id)
        if not raw:
            return None
        return raw[-1]

    def _lock_success_result_codes(self) -> tuple[int, ...]:
        value = self._lock_cfg().get("success_result_codes", (0,))
        if isinstance(value, int):
            return (value,)
        result: list[int] = []
        for code in value:
            try:
                result.append(int(code))
            except (TypeError, ValueError):
                continue
        return tuple(dict.fromkeys(result)) or (0,)

    async def _async_send_lock_action(self, *, action_unlock: bool, allow_retry: bool) -> None:
        unlock_dp = self._get_unlock_dp()
        self.raw_dps.pop(unlock_dp, None)
        payload = self._build_unlock_payload(action_unlock=action_unlock)
        action_name = "unlock" if action_unlock else "lock"
        _LOGGER.debug("Sending %s command (DP %d, %d bytes)", action_name, unlock_dp, len(payload))
        try:
            await self._session.async_send_dp_fire_and_forget(unlock_dp, 0, payload)
        except Exception as exc:
            _LOGGER.warning("%s command failed, reconnecting: %s", action_name.capitalize(), exc)
            await self._session.async_disconnect()
            await self._async_ensure_connected()
            payload = self._build_unlock_payload(action_unlock=action_unlock)
            await self._session.async_send_dp_fire_and_forget(unlock_dp, 0, payload)

        await self._fetch_status()
        result_code = self._dp_result_code(unlock_dp)
        success_codes = self._lock_success_result_codes()
        if allow_retry and result_code not in (None, *success_codes):
            _LOGGER.warning(
                "DP%d returned result=%d after %s, forcing cloud refresh and retrying once",
                unlock_dp,
                result_code,
                action_name,
            )
            await self._async_refresh_check_code_from_cloud(force=True)
            await self._async_pair_central_from_cloud()
            await self._async_send_lock_action(action_unlock=action_unlock, allow_retry=False)
            return

        if result_code not in (None, *success_codes):
            raise UpdateFailed(
                f"DP{unlock_dp} returned result={result_code} after {action_name}; "
                "lock rejected the command"
            )

        self.async_set_updated_data(self.state)
        self._reset_idle_timer()

    async def async_lock(self) -> None:
        async with self._op_lock:
            if self._gateway_control_preferred() and await self._async_send_gateway_lock_action(action_unlock=False):
                return
            await self._async_refresh_check_code_from_cloud(
                force=bool(self._lock_cfg().get("use_cloud_check_payload"))
            )
            await self._async_ensure_connected()
            await self._async_pair_central_from_cloud()
            await self._async_send_lock_action(action_unlock=False, allow_retry=True)

    async def async_unlock(self) -> None:
        async with self._op_lock:
            if self._gateway_control_preferred() and await self._async_send_gateway_lock_action(action_unlock=True):
                return
            await self._async_refresh_check_code_from_cloud(
                force=bool(self._lock_cfg().get("use_cloud_check_payload"))
            )
            await self._async_ensure_connected()
            await self._async_pair_central_from_cloud()
            await self._async_send_lock_action(action_unlock=True, allow_retry=True)

    async def async_set_double_lock(self, enabled: bool) -> None:
        dl_cfg = self._profile.get("entities", {}).get("double_lock_switch")
        if not dl_cfg:
            _LOGGER.warning("Double lock not supported by this device profile")
            return
        dp = dl_cfg["dp"]
        async with self._op_lock:
            await self._async_ensure_connected()
            await self._session.async_send_dp_bool(dp, enabled)
            self.state["double_lock"] = enabled
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()

    async def async_set_volume(self, volume: int) -> None:
        vol_cfg = self._profile.get("entities", {}).get("volume_select")
        if not vol_cfg:
            _LOGGER.warning("Volume control not supported by this device profile")
            return
        dp = vol_cfg["dp"]
        async with self._op_lock:
            await self._async_ensure_connected()
            await self._session.async_send_dp(dp, 4, bytes([volume]))  # type=4 (ENUM)
            self.state["volume"] = volume
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()

    async def async_set_passage_mode(self, passage_on: bool) -> None:
        """Toggle passage mode. Inverted from DP 33 (auto_lock).

        passage_on=True  → auto_lock=False → lock stays open
        passage_on=False → auto_lock=True  → lock auto-locks normally
        """
        pm_cfg = self._profile.get("entities", {}).get("passage_mode_switch")
        if not pm_cfg:
            _LOGGER.warning("Passage mode not supported by this device profile")
            return
        dp = pm_cfg["dp"]
        auto_lock_val = not passage_on
        async with self._op_lock:
            await self._async_ensure_connected()
            await self._session.async_send_dp_bool(dp, auto_lock_val)
            self.state["auto_lock"] = auto_lock_val
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()

    async def async_set_auto_lock_time(self, seconds: int) -> None:
        alt_cfg = self._profile.get("entities", {}).get("auto_lock_time_number")
        if not alt_cfg:
            _LOGGER.warning("Auto-lock time not supported by this device profile")
            return
        dp = alt_cfg["dp"]
        async with self._op_lock:
            await self._async_ensure_connected()
            await self._session.async_send_dp(dp, 2, struct.pack(">I", seconds))  # type=2 (VALUE)
            self.state["auto_lock_time"] = seconds
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()

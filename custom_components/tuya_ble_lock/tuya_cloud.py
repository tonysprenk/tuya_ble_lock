"""Async Tuya mobile API client for BLE auth key retrieval.

Adapted from tuya_mobile_api.py — rewritten from requests to aiohttp.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
import uuid as uuid_mod
import base64
from urllib.parse import urlencode
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

_LOGGER = logging.getLogger(__name__)

# Constants (same values as in original mobile API)
DEFAULT_CERT_SIGN = (
    "93:21:9F:C2:73:E2:20:0F:4A:DE:E5:F7:19:1D:C6:56:"
    "BA:2A:2D:7B:2F:F5:D2:4C:D5:5C:4B:61:55:00:1E:40"
)
DEFAULT_BMP_KEY = "f3hd7pet4p83kemjdf5wqsa5tavrv579"
DEFAULT_CLIENT_ID = "3cxxt3au9x33ytvq3h9j"
DEFAULT_APP_SECRET = "5gdtanjtf38vyxkqh87cjwfcqjhvjjqa"

MOBILE_REGIONS = {
    "us": "https://a1.tuyaus.com",
    "eu": "https://a1.tuyaeu.com",
    "cn": "https://a1.tuyacn.com",
    "in": "https://a1.tuyain.com",
    "nz": "https://a1.tuyaus.com",
}

OPENAPI_REGIONS = {
    "us": "https://openapi.tuyaus.com",
    "eu": "https://openapi.tuyaeu.com",
    "cn": "https://openapi.tuyacn.com",
    "in": "https://openapi.tuyain.com",
    "nz": "https://openapi.tuyaus.com",
}

OPENAPI_TOKEN_REFRESH_SKEW_SECONDS = 60
_OPENAPI_TOKEN_CACHE: dict[tuple[str, str, str], dict[str, Any]] = {}

SIGN_PARAMS = [
    "a", "v", "lat", "lon", "et", "lang", "deviceId",
    "imei", "imsi", "appVersion", "ttid", "isH5",
    "h5Token", "os", "clientId", "postData", "time",
    "n4h5", "sid", "sp", "requestId",
]


def _post_data_hash(post_data: str) -> str:
    """MD5 hash with Tuya's byte-rearrangement quirk."""
    h = hashlib.md5(post_data.encode()).hexdigest()
    return h[8:16] + h[0:8] + h[24:32] + h[16:24]


def _sign(params: dict[str, str], hmac_key: str) -> str:
    sorted_keys = sorted(params.keys())
    parts = []
    for key in sorted_keys:
        if key not in SIGN_PARAMS:
            continue
        val = str(params[key])
        if not val:
            continue
        if key == "postData":
            val = _post_data_hash(val)
        parts.append(f"{key}={val}")
    feed = "||".join(parts)
    return hmac.new(hmac_key.encode(), feed.encode(), hashlib.sha256).hexdigest()


class TuyaMobileAPIAsync:
    """Async Tuya mobile API client (a1.tuyaus.com/api.json)."""

    def __init__(self, session, region: str = "us", device_id: str | None = None):
        self._session = session
        self._region = region
        self.base_url = MOBILE_REGIONS.get(region, MOBILE_REGIONS["us"])
        self.device_id = device_id or os.urandom(32).hex()

        self.sid = ""
        self.ecode = ""
        self.uid = ""
        self._hmac_key = f"{DEFAULT_CERT_SIGN}_{DEFAULT_BMP_KEY}_{DEFAULT_APP_SECRET}"

    async def _call(
        self, action: str, version: str = "1.0",
        post_data: dict | None = None, country_code: str = "",
        extra_params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Make a signed API call to /api.json."""
        request_id = str(uuid_mod.uuid4())
        t = str(int(time.time()))

        params: dict[str, str] = {
            "a": action,
            "v": version,
            "clientId": DEFAULT_CLIENT_ID,
            "deviceId": self.device_id,
            "os": "Android",
            "lang": "en",
            "ttid": "tuyaSmart",
            "appVersion": "7.2.8",
            "sdkVersion": "3.29.5",
            "time": t,
            "requestId": request_id,
        }
        if self.sid:
            params["sid"] = self.sid
        if country_code:
            params["countryCode"] = country_code
        if extra_params:
            for key, value in extra_params.items():
                if value is not None:
                    params[key] = str(value)
        if post_data is not None:
            params["postData"] = json.dumps(post_data, separators=(",", ":"))
        params["sign"] = _sign(params, self._hmac_key)

        url = self.base_url + "/api.json"
        headers = {"User-Agent": "TuyaSmart/7.2.8 (Android)"}
        _LOGGER.debug("Tuya API action: %s", action)
        async with self._session.get(url, params=params, headers=headers) as resp:
            resp.raise_for_status()
            result = await resp.json(content_type=None)
            _LOGGER.debug("Tuya API success: %s", result.get("success") is True)
            return result

    async def async_login(self, country_code: str, email: str, password: str) -> dict:
        passwd_md5 = hashlib.md5(password.encode()).hexdigest()
        payload = {
            "countryCode": country_code,
            "email": email,
            "passwd": passwd_md5,
            "options": '{"group": 1}',
            "token": "",
            "ifencrypt": 0,
        }
        result = await self._call(
            "thing.m.user.email.password.login",
            version="3.0",
            post_data=payload,
            country_code=country_code,
        )
        if result.get("success"):
            user_data = result.get("result", {})
            self.sid = user_data.get("sid", "")
            self.ecode = user_data.get("ecode", "")
            self.uid = user_data.get("uid", "")
        return result

    async def async_get_ble_auth_key(self, device_uuid: str, device_mac: str = "") -> dict:
        payload = {"uuid": device_uuid}
        if device_mac:
            payload["mac"] = device_mac
        return await self._call(
            "m.thing.device.auth.key.get",
            version="3.0",
            post_data=payload,
        )

    async def async_get_home_list(self) -> dict:
        return await self._call(
            "tuya.m.location.list",
            version="2.1",
            post_data={},
        )

    async def async_list_devices(self, gid: int | str) -> dict:
        return await self._call(
            "tuya.m.my.group.device.list", version="2.0",
            post_data={}, extra_params={"gid": gid},
        )

    async def async_get_device_dps(self, gid: int | str, device_id: str) -> dict:
        return await self._call(
            "tuya.m.device.dp.get", version="2.0",
            post_data={"devId": device_id}, extra_params={"gid": gid},
        )

    async def async_publish_device_dps(
        self,
        device_id: str,
        dps: dict[str, Any],
        *,
        gid: int | str | None = None,
    ) -> dict:
        """Publish DP commands through Tuya's mobile/gateway path."""
        payload: dict[str, Any] = {
            "devId": device_id,
            "gwId": device_id,
            "dps": {str(key): value for key, value in dps.items()},
        }
        return await self._call(
            "tuya.m.device.dp.publish",
            version="1.0",
            post_data=payload,
            extra_params={"gid": gid} if gid is not None else None,
        )

    async def async_get_mqtt_config(self, link_id: str) -> dict:
        """Get Tuya open-hub MQTT connection parameters for status sync."""
        return await self._call(
            "device.openHubConfig",
            version="1.0",
            post_data={
                "uid": self.uid,
                "link_id": link_id,
                "link_type": "mqtt",
                "topics": "device",
                "msg_encrypted_version": "1.0",
            },
        )

    async def async_find_device_by_mac(self, device_mac: str) -> dict | None:
        """Look up device info by MAC address via cloud API.

        Iterates homes and their devices, matching by MAC (case-insensitive,
        colon-stripped). Returns dict with uuid, devId, localKey, name or None.
        """
        mac_clean = device_mac.replace(":", "").upper()
        homes_resp = await self.async_get_home_list()
        homes_result = homes_resp.get("result", {})
        if isinstance(homes_result, dict):
            homes_result = homes_result.get("result", [])
        for home in homes_result:
            gid = home.get("groupId") or home.get("gid")
            if not gid:
                continue
            devs_resp = await self.async_list_devices(gid)
            devs_result = devs_resp.get("result", {})
            if isinstance(devs_result, dict):
                devs_result = devs_result.get("result", [])
            for dev in devs_result:
                dev_mac = (dev.get("mac") or "").replace(":", "").upper()
                if dev_mac == mac_clean:
                    return {
                        "uuid": dev.get("uuid", ""),
                        "devId": dev.get("devId", ""),
                        "localKey": dev.get("localKey", ""),
                        "name": dev.get("name", ""),
                        "productId": dev.get("productId", ""),
                        "gid": gid,
                    }
        return None

    async def async_find_device_by_dev_id(self, device_id: str) -> dict | None:
        """Look up device info by devId so follow-up calls know the gid/home."""
        homes_resp = await self.async_get_home_list()
        homes_result = homes_resp.get("result", {})
        if isinstance(homes_result, dict):
            homes_result = homes_result.get("result", [])
        for home in homes_result:
            gid = home.get("groupId") or home.get("gid")
            if not gid:
                continue
            devs_resp = await self.async_list_devices(gid)
            devs_result = devs_resp.get("result", {})
            if isinstance(devs_result, dict):
                devs_result = devs_result.get("result", [])
            for dev in devs_result:
                if dev.get("devId") == device_id:
                    return {
                        "uuid": dev.get("uuid", ""),
                        "devId": dev.get("devId", ""),
                        "localKey": dev.get("localKey", ""),
                        "name": dev.get("name", ""),
                        "productId": dev.get("productId", ""),
                        "gid": gid,
                        "raw": dev,
                    }
        return None


class TuyaOpenAPIAsync:
    """Small async Tuya OpenAPI client for open-hub MQTT status sync."""

    def __init__(
        self,
        session,
        *,
        region: str,
        access_id: str,
        access_secret: str,
    ) -> None:
        self._session = session
        self.base_url = OPENAPI_REGIONS.get(region, OPENAPI_REGIONS["us"])
        self.access_id = access_id
        self.access_secret = access_secret
        self.access_token = ""
        self.uid = ""

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not self.access_token and path != "/v1.0/token":
            await self.async_get_token()

        params = {key: str(value) for key, value in (params or {}).items() if value is not None}
        body_text = json.dumps(body, separators=(",", ":")) if body is not None else ""
        timestamp = str(int(time.time() * 1000))
        nonce = uuid_mod.uuid4().hex
        content_hash = hashlib.sha256(body_text.encode()).hexdigest()
        sign_url = _openapi_sign_url(path, params)
        string_to_sign = f"{method.upper()}\n{content_hash}\nclient_id:{self.access_id}\n\n{sign_url}"
        sign_payload = f"{self.access_id}{self.access_token}{timestamp}{nonce}{string_to_sign}"
        sign = hmac.new(
            self.access_secret.encode(),
            sign_payload.encode(),
            hashlib.sha256,
        ).hexdigest().upper()
        headers = {
            "client_id": self.access_id,
            "sign": sign,
            "t": timestamp,
            "sign_method": "HMAC-SHA256",
            "nonce": nonce,
            "Signature-Headers": "client_id",
            "Content-Type": "application/json",
        }
        if self.access_token:
            headers["access_token"] = self.access_token

        async with self._session.request(
            method.upper(),
            self.base_url + path,
            params=params or None,
            data=body_text if body is not None else None,
            headers=headers,
        ) as resp:
            resp.raise_for_status()
            result = await resp.json(content_type=None)
            _LOGGER.debug("Tuya OpenAPI success: %s", result.get("success") is True)
            return result

    async def async_get_token(self) -> dict[str, Any]:
        cache_key = (self.base_url, self.access_id, self.access_secret)
        cached = _OPENAPI_TOKEN_CACHE.get(cache_key)
        if cached and time.monotonic() < cached["expires_at"]:
            self.access_token = cached["access_token"]
            self.uid = cached["uid"]
            return {
                "success": True,
                "result": {
                    "access_token": self.access_token,
                    "uid": self.uid,
                    "expire_time": int(cached["expires_at"] - time.monotonic()),
                },
            }

        result = await self._request("GET", "/v1.0/token", params={"grant_type": "1"})
        if result.get("success"):
            token = result.get("result", {})
            self.access_token = token.get("access_token", "")
            self.uid = token.get("uid", "")
            expire_time = token.get("expire_time", 0)
            try:
                ttl = max(float(expire_time) - OPENAPI_TOKEN_REFRESH_SKEW_SECONDS, 0.0)
            except (TypeError, ValueError):
                ttl = 0.0
            if self.access_token and ttl > 0:
                _OPENAPI_TOKEN_CACHE[cache_key] = {
                    "access_token": self.access_token,
                    "uid": self.uid,
                    "expires_at": time.monotonic() + ttl,
                }
        return result

    async def async_get_open_hub_config(self, link_id: str) -> dict[str, Any]:
        if not self.uid:
            await self.async_get_token()
        return await self._request(
            "POST",
            "/v1.0/iot-03/open-hub/access-config",
            body={
                "uid": self.uid,
                "link_id": link_id,
                "link_type": "mqtt",
                "topics": "device",
                "msg_encrypted_version": "1.0",
            },
        )

    async def async_get_device_status(self, device_id: str) -> dict[str, Any]:
        """Get the latest Tuya OpenAPI status list for one device."""
        return await self._request("GET", f"/v1.0/iot-03/devices/{device_id}/status")

    async def async_get_door_password_ticket(self, device_id: str) -> dict[str, Any]:
        """Get a temporary ticket for password-free smart-lock operations."""
        return await self._request("POST", f"/v1.0/smart-lock/devices/{device_id}/password-ticket")

    async def async_operate_door_password_free(
        self,
        device_id: str,
        *,
        open_door: bool,
    ) -> dict[str, Any]:
        """Lock or unlock a smart lock using Tuya's ticket-based OpenAPI."""
        ticket_resp = await self.async_get_door_password_ticket(device_id)
        if ticket_resp.get("success") is not True:
            return ticket_resp
        ticket = ticket_resp.get("result")
        ticket_id = ticket.get("ticket_id") if isinstance(ticket, dict) else None
        if not isinstance(ticket_id, str) or not ticket_id.strip():
            return {"success": False, "code": "invalid_ticket"}

        return await self._request(
            "POST",
            f"/v1.0/smart-lock/devices/{device_id}/password-free/door-operate",
            body={"ticket_id": ticket_id, "open": bool(open_door)},
        )


def _openapi_sign_url(path: str, params: dict[str, str]) -> str:
    if not params:
        return path
    return f"{path}?{urlencode(sorted(params.items()))}"


def _redact_cloud_value(value: Any) -> Any:
    """Redact obvious secrets before writing mobile API payloads to HA logs."""
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, inner in value.items():
            lowered = key.lower()
            if lowered in {
                "cuid",
                "ecode",
                "email",
                "localkey",
                "authkey",
                "passwd",
                "password",
                "receiver",
                "sid",
                "token",
                "uid",
                "useralias",
                "username",
            }:
                redacted[key] = "<redacted>"
            else:
                redacted[key] = _redact_cloud_value(inner)
        return redacted
    if isinstance(value, list):
        return [_redact_cloud_value(item) for item in value]
    return value


def _redact_cloud_log_value(value: Any) -> Any:
    """Redact a cloud log value that may be a JSON-encoded string."""
    if isinstance(value, str):
        try:
            return _redact_cloud_value(json.loads(value))
        except Exception:
            return "<redacted>" if value else value
    return _redact_cloud_value(value)


def _openapi_status_summary(status_items: Any) -> list[tuple[str, str]]:
    if not isinstance(status_items, list):
        return []
    summary: list[tuple[str, str]] = []
    for item in status_items:
        if not isinstance(item, dict):
            continue
        code = item.get("code")
        value = item.get("value")
        summary.append((str(code), type(value).__name__))
    return summary


async def async_fetch_auth_key_only(
    hass: HomeAssistant, device_uuid: str, email: str, password: str,
    country_code: str, region: str,
) -> str:
    """Lightweight helper: login + get auth key only (no device lookup).

    Returns auth_key hex string. Used by standalone pairing when UUID is already known.
    """
    from .mobile_session import async_get_mobile_client

    client = await async_get_mobile_client(hass, email, password, country_code, region)

    resp = await client.async_get_ble_auth_key(device_uuid)
    if not resp.get("success"):
        error = resp.get("errorMsg", resp.get("msg", "Auth key fetch failed"))
        raise Exception(f"Auth key fetch failed: {error}")
    result = resp.get("result", {})
    auth_key = (
        result.get("authKey")
        or result.get("auth_key")
        or result.get("encryptedAuthKey")
        or ""
    )
    if not auth_key:
        raise Exception("Auth key not found in API response")
    return auth_key


async def async_fetch_auth_key(
    hass: HomeAssistant, device_uuid: str, email: str, password: str,
    country_code: str, region: str, device_mac: str = "",
) -> dict:
    """One-shot helper: login + get auth key + device info.

    Returns dict with keys: auth_key, uuid, local_key, device_id, name.
    If device_uuid is empty, looks up device by MAC via cloud API.
    """
    from .mobile_session import async_get_mobile_client

    client = await async_get_mobile_client(hass, email, password, country_code, region)

    cloud_info: dict = {}
    resolved_uuid = device_uuid

    # Look up device info by MAC (needed for UUID, localKey, devId)
    if device_mac:
        cloud_info = await client.async_find_device_by_mac(device_mac) or {}
        if cloud_info:
            if not resolved_uuid:
                resolved_uuid = cloud_info.get("uuid", "")

    if not resolved_uuid:
        raise Exception("Auth key fetch failed: no device UUID (BLE or cloud)")

    resp = await client.async_get_ble_auth_key(resolved_uuid, device_mac=device_mac)
    if not resp.get("success"):
        error = resp.get("errorMsg", resp.get("msg", "Auth key fetch failed"))
        raise Exception(f"Auth key fetch failed: {error}")
    result = resp.get("result", {})
    auth_key = (
        result.get("authKey")
        or result.get("auth_key")
        or result.get("encryptedAuthKey")
        or ""
    )
    if not auth_key:
        _LOGGER.warning("Auth key missing from Tuya response")

    return {
        "auth_key": auth_key,
        "uuid": resolved_uuid,
        "local_key": cloud_info.get("localKey", ""),
        "device_id": cloud_info.get("devId", ""),
        "name": cloud_info.get("name", ""),
        "product_id": cloud_info.get("productId", ""),
    }


async def async_fetch_check_code_dps(
    hass: HomeAssistant,
    email: str,
    password: str,
    country_code: str,
    region: str,
    device_id: str,
    source_dps: tuple[int, ...] = (73, 71),
) -> dict[int, bytes]:
    """Fetch current RAW DP payloads for the lock's check-code DPs from Tuya cloud."""
    bundle = await async_fetch_cloud_lock_bundle(
        hass=hass,
        email=email,
        password=password,
        country_code=country_code,
        region=region,
        device_id=device_id,
        source_dps=source_dps,
    )
    return bundle["raw_dps"]


async def async_publish_cloud_lock_dp(
    hass: HomeAssistant,
    email: str,
    password: str,
    country_code: str,
    region: str,
    device_id: str,
    dp_id: int,
    payload: bytes,
) -> dict[str, Any]:
    """Publish a RAW lock DP command through Tuya cloud/mobile gateway."""
    from .mobile_session import async_get_mobile_client

    client = await async_get_mobile_client(hass, email, password, country_code, region)

    device_info = await client.async_find_device_by_dev_id(device_id)
    if not device_info or not device_info.get("gid"):
        raise Exception(f"Could not resolve gid for device {device_id}")

    return await client.async_publish_device_dps(
        device_id,
        {str(dp_id): base64.b64encode(payload).decode()},
        gid=device_info.get("gid"),
    )


async def async_operate_openapi_door(
    hass: HomeAssistant,
    *,
    region: str,
    access_id: str,
    access_secret: str,
    device_id: str,
    open_door: bool,
) -> dict[str, Any]:
    """Lock or unlock a smart lock through Tuya's official OpenAPI flow."""
    session = async_get_clientsession(hass)
    client = TuyaOpenAPIAsync(
        session,
        region=region,
        access_id=access_id,
        access_secret=access_secret,
    )
    return await client.async_operate_door_password_free(device_id, open_door=open_door)


async def async_fetch_cloud_lock_bundle(
    hass: HomeAssistant,
    email: str,
    password: str,
    country_code: str,
    region: str,
    device_id: str,
    source_dps: tuple[int, ...] = (73, 71),
) -> dict[str, Any]:
    """Fetch cloud DP payloads and redacted device metadata in one login/session."""
    from .mobile_session import async_get_mobile_client

    client = await async_get_mobile_client(hass, email, password, country_code, region)

    device_info = await client.async_find_device_by_dev_id(device_id)
    if not device_info or not device_info.get("gid"):
        raise Exception(f"Could not resolve gid for device {device_id}")

    dp_resp = await client.async_get_device_dps(device_info["gid"], device_id)
    result = dp_resp.get("result", {})
    if isinstance(result, dict) and "result" in result:
        result = result["result"]
    if not isinstance(result, dict):
        raise Exception(f"Unexpected DP response: {dp_resp}")

    raw_dps: dict[int, bytes] = {}
    decoded_dps: dict[str, str] = {}
    for key, dp in result.items():
        if not isinstance(dp, dict):
            continue
        value = dp.get("value")
        if not isinstance(value, str):
            continue
        try:
            decoded = base64.b64decode(value)
        except Exception:
            continue
        decoded_dps[str(key)] = decoded.hex()

    for dp_id in source_dps:
        dp = result.get(str(dp_id))
        if dp_id == 47:
            if dp_resp.get("success") is not True:
                continue
            # Some mobile API versions return a native boolean rather than
            # a base64-encoded byte. Never bool() a string such as "false".
            motor = dp.get("value") if isinstance(dp, dict) else dp
            if type(motor) is bool:
                raw_dps[47] = bytes([motor])
                continue
        if not isinstance(dp, dict):
            continue
        value = dp.get("value")
        if not value or not isinstance(value, str):
            continue
        try:
            raw_dps[int(dp_id)] = base64.b64decode(value, validate=dp_id == 47)
        except Exception:
            _LOGGER.debug("Failed to decode cloud DP %s", dp_id)
    return {
        "raw_dps": raw_dps,
        "device_info": _redact_cloud_value(device_info.get("raw", device_info)),
        "device_info_keys": sorted(device_info.get("raw", device_info).keys()),
        "dp_response": _redact_cloud_value(dp_resp),
        "decoded_dp_hex": decoded_dps,
    }


def _motor_client(hass, credentials) -> TuyaOpenAPIAsync:
    from .const import CONF_TUYA_ACCESS_ID, CONF_TUYA_ACCESS_SECRET, CONF_TUYA_REGION

    return TuyaOpenAPIAsync(
        async_get_clientsession(hass),
        region=credentials[CONF_TUYA_REGION],
        access_id=credentials[CONF_TUYA_ACCESS_ID],
        access_secret=credentials[CONF_TUYA_ACCESS_SECRET],
    )


async def async_read_motor_log(hass, credentials, device_id: str, since: int) -> tuple[int, bool] | None:
    """Read only the newest reported motor event, never a requested value."""
    end = time.time_ns() // 1_000_000
    if not 0 < since < end:
        return None
    response = await _motor_client(hass, credentials)._request(
        "GET", f"/v1.0/iot-03/devices/{device_id}/report-logs",
        params={"codes": "lock_motor_state", "end_time": end, "size": 20, "start_time": since},
    )
    if not isinstance(response, dict) or response.get("success") is not True:
        return None
    result = response.get("result")
    if not isinstance(result, dict) or result.get("device_id", device_id) != device_id or result.get("has_more"):
        return None
    events = result.get("logs", result.get("list"))
    if not isinstance(events, list):
        return None
    latest = None
    for event in events:
        if not isinstance(event, dict) or event.get("code") != "lock_motor_state":
            continue
        when, motor = event.get("event_time"), event.get("value")
        if type(when) is not int or when > end:
            return None
        if when <= since:
            continue
        if type(motor) is str and motor in ("true", "false"):
            motor = motor == "true"
        if type(motor) is not bool:
            return None
        if latest and when == latest[0] and motor != latest[1]:
            return None
        if not latest or when > latest[0]:
            latest = (when, motor)
    return latest


async def async_read_motor_property(hass, credentials, device_id: str) -> tuple[int, bool] | None:
    """Fetch only DP47 from the timestamped, read-only Tuya device shadow."""
    response = await _motor_client(hass, credentials)._request(
        "GET", f"/v2.0/cloud/thing/{device_id}/shadow/properties",
        params={"codes": "lock_motor_state"},
    )
    if not isinstance(response, dict) or response.get("success") is not True:
        return None
    result = response.get("result")
    items = result.get("properties") if isinstance(result, dict) else None
    if not isinstance(items, list):
        return None
    for item in items:
        if not isinstance(item, dict) or item.get("code") != "lock_motor_state":
            continue
        if item.get("dp_id", 47) != 47:
            continue
        when, value = item.get("time"), item.get("value")
        if type(when) is int and type(value) is bool:
            return when, value
    return None


async def async_fetch_openapi_status_bundle(
    hass: HomeAssistant,
    *,
    region: str,
    access_id: str,
    access_secret: str,
    device_id: str,
    status_code_map: dict[str, int],
    source_dps: tuple[int, ...] = (),
) -> dict[str, Any]:
    """Fetch OpenAPI device status and convert mapped codes to DP reports."""
    from .tuya_gateway import extract_dps_from_gateway_message

    session = async_get_clientsession(hass)
    client = TuyaOpenAPIAsync(
        session,
        region=region,
        access_id=access_id,
        access_secret=access_secret,
    )
    status_resp = await client.async_get_device_status(device_id)
    if not isinstance(status_resp, dict) or status_resp.get("success") is not True:
        raise ValueError("Tuya rejected the status request")
    status_items = status_resp.get("result")
    if not isinstance(status_items, list):
        raise ValueError("Unexpected Tuya status format")

    reports = extract_dps_from_gateway_message(
        {"data": {"devId": device_id, "status": status_items}},
        device_id,
        status_code_map,
    )
    source_set = {int(dp_id) for dp_id in source_dps}
    raw_dps: dict[int, bytes] = {}
    for report in reports:
        dp_id = int(report["id"])
        if source_set and dp_id not in source_set:
            continue
        raw_dps[dp_id] = bytes(report["raw"])

    return {
        "raw_dps": raw_dps,
        "status_summary": _openapi_status_summary(status_items),
        "status_response": _redact_cloud_value(status_resp),
    }

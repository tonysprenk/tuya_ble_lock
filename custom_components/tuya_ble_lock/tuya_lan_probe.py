"""Read-only Tuya LAN gateway probing helpers."""

from __future__ import annotations

import socket
from typing import Any


from .const import (
    CONF_TUYA_COUNTRY,
    CONF_TUYA_EMAIL,
    CONF_TUYA_PASSWORD,
    CONF_TUYA_REGION,
)
from .mobile_session import async_get_mobile_client
from .gateway_config import find_gateway_host, is_lan_host as _is_private_ipv4_host

DEVICE_ID_KEYS = ("devId", "id", "device_id")
LOCAL_KEY_KEYS = ("localKey", "local_key", "localkey")
HOST_KEYS = ("localIp", "local_ip", "ipAddr", "ipaddr", "host", "address", "ip")
NODE_ID_KEYS = ("nodeId", "node_id", "cid", "meshId")
GATEWAY_MARKERS = ("gateway", "网关", "bluetooth", "ble", "lan ya")
LAN_PORTS = (6668, 6667, 6666)
LAN_PROTOCOL_VERSIONS = (3.4, 3.5, 3.3)


def _first_string(device: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = device.get(key)
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return ""


def extract_lan_details(device: dict[str, Any] | None) -> dict[str, str]:
    """Extract common LAN fields from Tuya mobile/cloud device metadata."""
    device = device or {}
    return {
        "device_id": _first_string(device, DEVICE_ID_KEYS),
        "local_key": _first_string(device, LOCAL_KEY_KEYS),
        "host": _first_string(device, HOST_KEYS),
        "node_id": _first_string(device, NODE_ID_KEYS),
    }


def _is_gateway_like(device: dict[str, Any]) -> bool:
    text = " ".join(
        str(device.get(key, ""))
        for key in ("name", "productName", "product_name", "model", "category", "productId")
    ).lower()
    return any(marker in text for marker in GATEWAY_MARKERS)


def select_gateway_candidate(
    lock_device_id: str,
    devices: list[dict[str, Any]],
    *,
    explicit_gateway_id: str | None = None,
) -> dict[str, Any] | None:
    """Require one unambiguous parent from the lock's own household."""
    lock = next((d for d in devices if extract_lan_details(d)["device_id"] == lock_device_id), None)
    if not lock:
        return None
    lock_key = extract_lan_details(lock)["local_key"]
    candidates = []
    shared = []
    for device in devices:
        details = extract_lan_details(device)
        if not details["device_id"] or details["device_id"] == lock_device_id:
            continue
        if lock.get("gid") is not None and device.get("gid") != lock["gid"]:
            continue
        if explicit_gateway_id:
            if details["device_id"] == explicit_gateway_id:
                return device
            continue
        if details["node_id"]:
            continue
        if lock_key and details["local_key"] == lock_key:
            shared.append(device)
        elif _is_gateway_like(device):
            candidates.append(device)
    matches = shared or candidates
    return matches[0] if len(matches) == 1 else None


def _redact_device_summary(device: dict[str, Any]) -> dict[str, Any]:
    details = extract_lan_details(device)
    return {
        "device_id": details["device_id"],
        "name": device.get("name") or device.get("productName") or device.get("product_name"),
        "category": device.get("category"),
        "product_id": device.get("productId") or device.get("product_id"),
        "host": details["host"],
        "node_id": details["node_id"],
        "local_key_present": bool(details["local_key"]),
        "online": device.get("online") if "online" in device else device.get("isOnline"),
        "gid": device.get("gid"),
    }


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {str(key): _jsonable(inner) for key, inner in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(inner) for inner in value]
    return repr(value)


def _call_result(func, *args) -> dict[str, Any]:
    try:
        return {"ok": True, "value": _jsonable(func(*args))}
    except Exception as exc:  # pragma: no cover - exact tinytuya exceptions vary by version
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def _append_unique_text(values: list[str], value: Any) -> None:
    if value is None:
        return
    text = str(value).strip()
    if text and text not in values:
        values.append(text)


def child_cid_candidates(
    lock_device_id: str,
    *,
    device_uuid: str = "",
    node_id: str = "",
    explicit_child_cid: str = "",
) -> tuple[str, ...]:
    """Return likely gateway child CIDs for a Tuya BLE subdevice."""
    candidates: list[str] = []
    _append_unique_text(candidates, explicit_child_cid)
    _append_unique_text(candidates, device_uuid)
    _append_unique_text(candidates, node_id)
    _append_unique_text(candidates, lock_device_id)
    return tuple(candidates)


def _raw_bytes_from_lan_value(value: Any) -> bytes | None:
    if isinstance(value, bool):
        return b"\x01" if value else b"\x00"
    if isinstance(value, int) and 0 <= value <= 0xFFFFFFFF:
        return value.to_bytes(4, "big")
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        if not value:
            return b""
        return value.encode()
    return None


def extract_dps_from_lan_status(status: dict[str, Any] | None, status_dps: tuple[int, ...]) -> list[dict[str, Any]]:
    """Convert a tinytuya LAN status response into coordinator DP reports."""
    if not isinstance(status, dict):
        return []
    dps = status.get("dps")
    if not isinstance(dps, dict):
        return []

    reports = []
    for dp_id in status_dps:
        value = dps.get(str(dp_id), dps.get(dp_id))
        if dp_id == 47:
            if type(value) not in (int, bool) or value not in (0, 1):
                continue
            value = bool(value)
        if dp_id == 9 and isinstance(value, str):
            from .device_profiles import BATTERY_STATE_MAP
            value = next((bytes([k]) for k, v in BATTERY_STATE_MAP.items() if v == value), None)
        raw = _raw_bytes_from_lan_value(value)
        if raw is not None:
            reports.append({"id": dp_id, "raw": raw})
    return reports


def read_tinytuya_gateway_status(
    tinytuya_module,
    *,
    gateway_id: str,
    host: str,
    local_key: str,
    child_id: str,
    child_cids: tuple[str, ...],
    status_dps: tuple[int, ...],
    version: float = 3.4,
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Read subdevice DPs through the local gateway without sending control commands."""
    gateway = tinytuya_module.Device(
        gateway_id,
        host,
        local_key,
        version=version,
        connection_timeout=timeout,
        connection_retry_limit=1,
    )
    if hasattr(gateway, "set_socketRetryLimit"):
        gateway.set_socketRetryLimit(1)
    if hasattr(gateway, "set_socketPersistent"):
        gateway.set_socketPersistent(False)

    try:
        subdevice_query = gateway.subdev_query()
        # Online/nearby also lists other locks. Only trust identifiers from this entry.
        known = tuple(dict.fromkeys((*child_cids, child_id)))
        data = subdevice_query.get("data") if isinstance(subdevice_query, dict) else None
        online = data.get("online") if isinstance(data, dict) else None
        if isinstance(online, list):
            matching = tuple(cid for cid in known if cid in online)
            if not matching:
                return {"dps": [], "child_online": False}
            known = matching
        for cid in known:
            child = tinytuya_module.Device(child_id, cid=cid, parent=gateway)
            status = child.status()
            if isinstance(status, dict) and status.get("cid") not in (None, cid):
                continue
            reports = extract_dps_from_lan_status(status, status_dps)
            if reports:
                return {"cid": cid, "status": _jsonable(status), "dps": reports}
        return {"cid": "", "status": None, "dps": [],
                "child_online": True if isinstance(online, list) else None}
    finally:
        if hasattr(gateway, "set_socketPersistent"):
            try:
                gateway.set_socketPersistent(False)
            except Exception:
                pass


def probe_tcp_ports(host: str, ports: tuple[int, ...] = LAN_PORTS, timeout: float = 2.0) -> list[dict[str, Any]]:
    """Check whether common Tuya LAN TCP ports accept connections."""
    results = []
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                results.append({"port": port, "open": True})
        except OSError as exc:
            results.append({"port": port, "open": False, "error": f"{type(exc).__name__}: {exc}"})
    return results


def probe_tinytuya_gateway(
    tinytuya_module,
    *,
    gateway_id: str,
    host: str,
    local_key: str,
    child_id: str,
    child_cids: tuple[str, ...],
    status_dps: tuple[int, ...],
    versions: tuple[float, ...] = LAN_PROTOCOL_VERSIONS,
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Run read-only tinytuya checks against a gateway and optional child."""
    attempts = []
    for version in versions:
        attempt: dict[str, Any] = {"version": version}
        gateway = None
        try:
            gateway = tinytuya_module.Device(
                gateway_id,
                host,
                local_key,
                version=version,
                connection_timeout=timeout,
                connection_retry_limit=1,
            )
            if hasattr(gateway, "set_socketRetryLimit"):
                gateway.set_socketRetryLimit(1)
            if hasattr(gateway, "set_socketPersistent"):
                gateway.set_socketPersistent(True)

            attempt["gateway_status"] = _call_result(gateway.status)
            attempt["subdevice_query"] = _call_result(gateway.subdev_query)

            all_cids = tuple(dict.fromkeys((*child_cids, child_id)))
            subdevices = []
            for cid in all_cids:
                child = tinytuya_module.Device(child_id, cid=cid, parent=gateway)
                child_result = {
                    "cid": cid,
                    "status": _call_result(child.status),
                }
                if status_dps:
                    child_result["updatedps"] = _call_result(child.updatedps, list(status_dps))
                subdevices.append(child_result)
            attempt["subdevices"] = subdevices
            if subdevices:
                attempt["subdevice_status"] = subdevices[0]["status"]
                if status_dps:
                    attempt["subdevice_updatedps"] = subdevices[0]["updatedps"]
        except Exception as exc:
            attempt["setup_error"] = f"{type(exc).__name__}: {exc}"
        finally:
            if gateway is not None and hasattr(gateway, "set_socketPersistent"):
                try:
                    gateway.set_socketPersistent(False)
                except Exception:
                    pass
        attempts.append(attempt)
    return {"attempts": attempts}


async def _async_fetch_mobile_inventory(
    hass,
    credentials: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    client = await async_get_mobile_client(
        hass, credentials[CONF_TUYA_EMAIL], credentials[CONF_TUYA_PASSWORD],
        credentials[CONF_TUYA_COUNTRY], credentials[CONF_TUYA_REGION],
    )
    login = {"success": True}

    homes_resp = await client.async_get_home_list()
    homes = homes_resp.get("result", {})
    if isinstance(homes, dict):
        homes = homes.get("result", [])
    if not isinstance(homes, list):
        homes = []

    devices: list[dict[str, Any]] = []
    for home in homes:
        if not isinstance(home, dict):
            continue
        gid = home.get("groupId") or home.get("gid")
        if not gid:
            continue
        devs_resp = await client.async_list_devices(gid)
        devs_result = devs_resp.get("result", {})
        if isinstance(devs_result, dict):
            devs_result = devs_result.get("result", [])
        if not isinstance(devs_result, list):
            continue
        for item in devs_result:
            if isinstance(item, dict):
                device = dict(item)
                device["gid"] = gid
                devices.append(device)
    return login, devices


async def async_probe_gateway_lan(
    hass,
    *,
    credentials: dict[str, Any],
    lock_device_id: str,
    device_uuid: str = "",
    child_cid: str = "",
    gateway_device_id: str | None = None,
    host: str | None = None,
    status_dps: tuple[int, ...] = (),
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Discover gateway metadata and run read-only LAN probes from Home Assistant."""
    login, devices = await _async_fetch_mobile_inventory(hass, credentials)
    result: dict[str, Any] = {
        "lock_device_id": lock_device_id,
        "login_success": bool(login.get("success")),
        "device_count": len(devices),
        "devices": [_redact_device_summary(device) for device in devices],
    }
    if not login.get("success"):
        result["login_response"] = _jsonable(login)
        return result

    lock_device = next(
        (device for device in devices if extract_lan_details(device)["device_id"] == lock_device_id),
        None,
    )
    gateway_device = select_gateway_candidate(
        lock_device_id,
        devices,
        explicit_gateway_id=gateway_device_id,
    )
    result["lock"] = _redact_device_summary(lock_device or {})
    result["gateway"] = _redact_device_summary(gateway_device or {})

    lock_details = extract_lan_details(lock_device)
    gateway_details = extract_lan_details(gateway_device)
    gateway_host = host or gateway_details["host"]
    local_key = gateway_details["local_key"] or lock_details["local_key"]
    gateway_id = gateway_details["device_id"]
    child_cids = child_cid_candidates(
        lock_device_id,
        explicit_child_cid=child_cid,
        device_uuid=device_uuid,
        node_id=lock_details["node_id"],
    )

    metadata_host = gateway_host
    if gateway_host and not _is_private_ipv4_host(gateway_host):
        if host:
            raise ValueError("A private IPv4 gateway address is required")
        gateway_host = ""

    if not gateway_host and gateway_id:
        gateway_host = await hass.async_add_executor_job(find_gateway_host, gateway_id)

    result["probe_input"] = {
        "gateway_id": gateway_id,
        "host": gateway_host,
        "metadata_host": metadata_host,
        "child_id": lock_device_id,
        "child_cids": list(child_cids),
        "local_key_present": bool(local_key),
        "status_dps": list(status_dps),
    }
    if not gateway_id or not gateway_host or not local_key:
        result["probe_skipped"] = "missing gateway_id, host, or local_key"
        return result

    result["tcp_ports"] = await hass.async_add_executor_job(
        probe_tcp_ports,
        gateway_host,
        LAN_PORTS,
        min(timeout, 3.0),
    )

    def _run_tinytuya_probe() -> dict[str, Any]:
        try:
            import tinytuya
        except ImportError as exc:
            return {"available": False, "error": f"ImportError: {exc}"}
        probe = probe_tinytuya_gateway(
            tinytuya,
            gateway_id=gateway_id,
            host=gateway_host,
            local_key=local_key,
            child_id=lock_device_id,
            child_cids=child_cids,
            status_dps=status_dps,
            timeout=timeout,
        )
        probe["available"] = True
        return probe

    result["tinytuya"] = await hass.async_add_executor_job(_run_tinytuya_probe)
    return result

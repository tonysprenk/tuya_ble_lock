"""Gateway identity and addressing, independent of the product profile."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network

_PRIVATE = tuple(IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def is_lan_host(value: str) -> bool:
    """Only allow private unicast IPv4 destinations for local Tuya requests."""
    try:
        address = IPv4Address(value)
    except ValueError:
        return False
    return any(address in net and address not in (net.network_address, net.broadcast_address)
               for net in _PRIVATE)


def find_gateway_host(gateway_id: str) -> str:
    """Listen for this gateway's advertisements in the executor. Never pick an arbitrary host."""
    if not gateway_id:
        return ""
    import tinytuya

    match = tinytuya.find_device(dev_id=gateway_id)
    if not isinstance(match, dict) or match.get("id") != gateway_id:
        return ""
    host = match.get("ip")
    return host if isinstance(host, str) and is_lan_host(host) else ""

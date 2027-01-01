"""Support report built from a small allowlist, without device or account data."""

from __future__ import annotations


async def async_get_config_entry_diagnostics(hass, entry) -> dict:
    """Report the last observed outcomes without reading or operating the lock."""
    coordinator = entry.runtime_data.coordinator
    return {
        "gateway": {
            "address_source": coordinator.lan_address_source,
            "status": coordinator.lan_status,
            "consecutive_failures": coordinator.gateway_failures,
        },
        "command": {
            "status": coordinator.last_command_status,
            "api_code": coordinator.last_api_code,
            "confirmation_source": coordinator.confirmation_source,
            "confirmation_ms": coordinator.confirmation_ms,
            "feedback_sources": sorted(coordinator._feedback_sources),
            "awaiting_feedback": coordinator.awaiting_motor,
            "awaiting_snapshot": coordinator._awaiting_snapshot,
            "locked_snapshot_uncertain": coordinator.locked_snapshot_uncertain,
        },
        "valid_motor_reports": coordinator.motor_reports,
        "motor_source": coordinator._motor_source,
        "cloud_failures": coordinator._cloud_failures,
    }

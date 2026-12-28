"""Short display labels for assessment-local device identities."""

from collections import Counter
import re


def short_computer_name(device: dict) -> str:
    """Only accept a short name from the Windows name fields."""
    for key in ("computerName", "hostName", "hostname"):
        value = device.get(key)
        if not isinstance(value, str):
            continue
        name = value.strip()
        if (re.fullmatch(r"[\w-]{1,15}", name) and not name.isdecimal()
                and not name.casefold().startswith(("id-", "sha256-"))
                and name.casefold() not in {"unknown", "none", "null", "redacted", "pending"}):
            return name
    return ""


def endpoint_labels(index, names=None):
    """Keep first-acceptance ordinals stable across retries and report selection."""
    devices = {}
    for row in sorted(index, key=lambda item: (item.get("receivedAt", ""), item.get("submissionId", ""))):
        device_id = row.get("deviceId")
        if device_id:
            devices[device_id] = short_computer_name(row) or devices.get(device_id, "")
    for device_id, name in (names or {}).items():
        devices.setdefault(device_id, name)
        if name:
            devices[device_id] = name
    counts = Counter(name.casefold() for name in devices.values() if name)
    labels = {}
    for position, (device_id, name) in enumerate(devices.items(), 1):
        fallback = f"Endpoint {position:02d}"
        if name and counts[name.casefold()] > 1:
            name = f"{name} ({fallback})"
        labels[device_id] = name or fallback
    return labels

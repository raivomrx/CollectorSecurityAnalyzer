"""Passive NTLM observations from the local Windows policy and Operational log."""

from datetime import datetime, timedelta


_EVENTS = {
    "8001": ("Audit", "Outgoing authentication"),
    "8002": ("Audit", "Incoming authentication"),
    "8003": ("Audit", "Domain authentication"),
    "4001": ("Blocked", "Outgoing authentication"),
    "4002": ("Blocked", "Incoming authentication"),
    "4003": ("Blocked", "Domain authentication"),
}
_STATES = {
    "READABLE": ("SUCCESS", "Readable"),
    "CHANNEL_MISSING": ("NOT_AVAILABLE", "The NTLM Operational channel is missing."),
    "CHANNEL_DISABLED": ("NOT_AVAILABLE", "The NTLM Operational channel is disabled."),
    "ACCESS_DENIED": ("ACCESS_DENIED", "Access to the NTLM Operational channel was denied."),
    "TIMEOUT": ("PARTIAL", "The NTLM log query reached its 3-second time limit."),
    "LIMIT_REACHED": ("PARTIAL", "The log query reached its 1,000-event limit. Counts cover only the newest events."),
    "UNSUPPORTED_VERSION": ("PARTIAL", "Unrecognized event versions were excluded from the counts."),
    "ERROR": ("FAILED", "The NTLM Operational log could not be read."),
}
_POLICIES = (
    ("NTLM_RESTRICTION_LEVEL", "Outbound restriction", ("Allow", "Audit all", "Deny all")),
    ("NTLM_INCOMING_AUDIT_LEVEL", "Incoming audit", ("Disabled", "Domain accounts", "All accounts")),
    ("LAN_MANAGER_AUTHENTICATION_LEVEL", "LAN Manager authentication level", tuple(str(i) for i in range(6))),
)


def valid_ntlm_summary(setting):
    """Reject extra fields, raw log material and inconsistent counts at ingestion."""
    state = setting.get("effectiveValue")
    if not isinstance(state, str) or state not in _STATES or setting.get("collectionStatus") != _STATES[state][0]:
        return False
    if setting.get("configuredValue") is not None or setting.get("source") != "RUNTIME_STATE":
        return False
    if setting.get("provider") != "Microsoft-Windows-NTLM" or setting.get("sourcePath") != "Microsoft-Windows-NTLM/Operational":
        return False
    # The standard privacy pass replaces empty diagnostic strings with a fixed marker.
    if setting.get("errorMessage") not in (None, "", "Diagnostic detail withheld by privacy policy.") or setting.get("errorCode"):
        return False
    data = setting.get("metadata")
    if not isinstance(data, dict) or setting.get("category") != "Protocols":
        return False
    fields = {"windowStart", "windowEnd"}
    readable = state in {"READABLE", "LIMIT_REACHED", "UNSUPPORTED_VERSION"}
    if readable:
        fields.update({"counts", "unknownVersions"})
    if set(data) != fields:
        return False
    try:
        start, end = [datetime.fromisoformat(data[key].replace("Z", "+00:00")) for key in ("windowStart", "windowEnd")]
    except (ValueError, AttributeError):
        return False
    if start.utcoffset() != timedelta(0) or end.utcoffset() != timedelta(0) or end - start != timedelta(days=7):
        return False
    if not readable:
        return True
    counts = data["counts"]
    if not isinstance(counts, dict) or not counts.keys() <= _EVENTS.keys():
        return False
    unknown = data["unknownVersions"]
    amounts = [*counts.values(), unknown]
    if not all(type(count) is int and 0 <= count <= 1000 for count in amounts) or sum(amounts) > 1000:
        return False
    return (state == "LIMIT_REACHED" and sum(amounts) == 1000
            or state == "UNSUPPORTED_VERSION" and unknown > 0
            or state == "READABLE" and unknown == 0)


def ntlm_audit(evidence):
    """Project the same endpoint summary into Lab and the offline report."""
    settings = {
        row["settingId"]: row
        for section in ("networkConfiguration", "securityPolicies", "security")
        for row in evidence.get(section, {}).get("settings", [])
        if isinstance(row, dict) and "settingId" in row
    }
    policies = []
    levels = {}
    for key, label, values in _POLICIES:
        row = settings.get(key, {})
        value = row.get("effectiveValue")
        source = row.get("source")
        if row.get("collectionStatus") == "SUCCESS" and type(value) is int and 0 <= value < len(values):
            display = values[value]
            if source in ("REGISTRY", "LOCAL_POLICY", "GROUP_POLICY", "MDM_POLICY"):
                levels[key] = value
        else:
            display = "Unknown"
        scope = {"REGISTRY": "Local registry", "LOCAL_POLICY": "Local policy", "DEFAULT": "Default",
                 "GROUP_POLICY": "Group Policy", "MDM_POLICY": "MDM"}.get(source, "Source unknown")
        policies.append({"label": label, "value": display, "source": scope})
    outgoing = levels.get("NTLM_RESTRICTION_LEVEL")
    incoming = levels.get("NTLM_INCOMING_AUDIT_LEVEL")
    if outgoing == 1 or incoming in (1, 2):
        audit = "Enabled for the indicated traffic"
    elif outgoing in (0, 2) and incoming == 0:
        audit = "Disabled in the observed settings"
    else:
        audit = "Unknown"
    setting = settings.get("NTLM_OPERATIONAL_SUMMARY")
    state = "NOT_COLLECTED"
    message = "No NTLM Operational summary was collected for this device."
    events = []
    window = ""
    audit_count = blocked_count = None
    if setting and valid_ntlm_summary(setting):
        state = setting["effectiveValue"]
        details = setting["metadata"]
        window = f'{details["windowStart"][:19]} – {details["windowEnd"][:19]} UTC'
        message = _STATES[state][1]
        if "counts" in details:
            events = [
                {"id": key, "kind": kind, "direction": direction, "count": details["counts"][key]}
                for key, (kind, direction) in _EVENTS.items() if details["counts"].get(key)
            ]
            audit_count = sum(event["count"] for event in events if event["kind"] == "Audit")
            blocked_count = sum(event["count"] for event in events if event["kind"] == "Blocked")
            if state == "READABLE":
                if not audit.startswith("Enabled"):
                    message = f"Limited visibility. Audit status is {audit.lower()}."
                elif not events:
                    message = "No matching events were found in the observed period."
                if events:
                    message += " Review legacy dependencies before tightening NTLM restrictions."
    elif setting:
        state, message = "ERROR", "The NTLM summary is incomplete or invalid."
    return {
        "state": state, "window": window, "auditStatus": audit, "policies": policies,
        "events": events, "auditCount": audit_count, "blockedCount": blocked_count, "message": message,
        "scope": "Observed settings only. Effective domain or MDM enforcement requires separate evidence.",
    }

"""LEEF 1.0 tab and 2.0 declared single-character delimiter network profile."""
from datetime import datetime, timezone
from ipaddress import ip_address
import re

def parse(payload):
    prefix, marker, rest = payload.partition("LEEF:")
    if not marker:
        raise ValueError("LEEF marker missing")
    version = rest.split("|", 1)[0]
    if version not in {"1.0", "2.0"}:
        raise ValueError("unsupported LEEF version")
    # LEEF header: version, vendor, product, product version, event ID, [delimiter], attributes.
    parts = rest.split("|", 6 if version == "2.0" else 5)
    if len(parts) != (7 if version == "2.0" else 6):
        raise ValueError("malformed LEEF header")
    _, vendor, product, product_version, event_id = parts[:5]
    if not all((vendor, product, product_version, event_id)):
        raise ValueError("empty LEEF header field")
    delimiter = "\t" if version == "1.0" else parts[5]
    if re.fullmatch(r"(?:0x|x)[0-9a-fA-F]{2}", delimiter):
        delimiter = chr(int(delimiter.split("x")[-1], 16))
    if len(delimiter) != 1 or delimiter in "=|\r\n" or (not delimiter.isprintable() and delimiter != "\t"):
        raise ValueError("unsupported LEEF delimiter")
    result = {"leef_version": version, "device_vendor": vendor, "device_product": product,
              "device_version": product_version, "leef_event_id": event_id, "header_prefix": prefix}
    for item in parts[-1].split(delimiter):
        key, sep, value = item.partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", key) or key in result or not value:
            raise ValueError("invalid or duplicate LEEF attribute")
        result[key] = value
    if "timestamp_from_devTime" in result or "explicit_action" in result:
        raise ValueError("reserved LEEF field")
    # Do not infer an action from event IDs, names or category labels.
    if ("action" in result) == ("act" in result):
        raise ValueError("exactly one explicit LEEF action required")
    result["explicit_action"] = result.get("action", result.get("act"))
    raw_time = result.get("devTime", "")
    if re.fullmatch(r"[0-9]{10}|[0-9]{13}", raw_time):
        n = int(raw_time)
        try:
            dt = datetime.fromtimestamp(n / (1000 if len(raw_time) == 13 else 1), timezone.utc)
        except (OverflowError, OSError) as exc:
            raise ValueError("invalid LEEF epoch") from exc
    else:
        if result.get("devTimeFormat"):
            raise ValueError("custom devTimeFormat not supported in this profile")
        dt = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("LEEF devTime must carry timezone or explicit epoch")
    result["timestamp_from_devTime"] = dt.isoformat()
    for key in ("src", "dst"):
        ip_address(result.get(key, ""))
    return result

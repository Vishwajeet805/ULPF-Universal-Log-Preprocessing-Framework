"""BSD syslog envelope plus explicitly timestamped key=value network decisions."""
import re
import shlex
from datetime import datetime
from ipaddress import ip_address

HEADER = re.compile(r"^<(?P<pri>\d{1,3})>(?P<bsd_timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<hostname>\S+)\s+(?P<tag>[\w.-]+(?:\[\d+\])?):\s*(?P<message>.*)$")
def parse(payload):
    m = HEADER.fullmatch(payload)
    if not m:
        raise ValueError("unsupported RFC3164 event envelope")
    result = m.groupdict()
    pri = int(result["pri"])
    if not 0 <= pri <= 191:
        raise ValueError("invalid syslog priority")
    result["severity"] = pri % 8
    result["facility"] = pri // 8
    for token in shlex.split(result["message"]):
        key, sep, value = token.partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z][\w.-]*", key) or key in result or not value:
            raise ValueError("invalid or duplicate syslog attribute")
        result[key] = value
    # BSD header omits year and timezone. Never derive them from receipt time.
    dt = datetime.fromisoformat(result.get("timestamp", "").replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("explicit timestamp with year/timezone required")
    for key in ("src", "dst"):
        ip_address(result.get(key, ""))
    return result

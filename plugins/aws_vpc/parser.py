"""AWS VPC Flow Logs: standard default version 2, 14 fields, traffic records only."""
from datetime import datetime, timezone
import re
from ipaddress import ip_address

FIELDS = "version account_id interface_id srcaddr dstaddr srcport dstport protocol packets bytes start end action log_status".split()

def parse(payload):
    values = payload.split()
    if len(values) != len(FIELDS):
        raise ValueError("expected 14 default VPC Flow Log fields")
    event = dict(zip(FIELDS, values))
    if event["version"] != "2" or event["log_status"] != "OK" or event["action"] not in {"ACCEPT", "REJECT"}:
        raise ValueError("unsupported VPC record version, status or action")
    if not re.fullmatch(r"(?:\d{12}|-)", event["account_id"]) or not re.fullmatch(r"eni-[a-fA-F0-9]+", event["interface_id"]):
        raise ValueError("invalid VPC flow identity")
    for key in ("srcaddr", "dstaddr"):
        ip_address(event[key])
    for key in ("packets", "bytes", "start", "end", "protocol"):
        if not re.fullmatch(r"[0-9]+", event[key]):
            raise ValueError("invalid numeric VPC field")
    if int(event["start"]) > int(event["end"]):
        raise ValueError("VPC start exceeds end")
    for key in ("srcport", "dstport"):
        if event[key] == "-":
            del event[key]
        elif not re.fullmatch(r"[0-9]+", event[key]):
            raise ValueError("invalid VPC port")
    # Explicit end time (Unix seconds); retain both source times.
    try:
        event["timestamp_from_end"] = datetime.fromtimestamp(int(event["end"]), timezone.utc).isoformat()
    except (OverflowError, OSError) as exc:
        raise ValueError("invalid VPC end time") from exc
    return event

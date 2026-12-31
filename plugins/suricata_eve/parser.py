"""Suricata EVE alert profile: require explicit final packet verdict."""
import json
from ipaddress import ip_address

def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate EVE JSON key")
        result[key] = value
    return result

def reject_constant(value):
    raise ValueError("non-finite JSON number")

def parse(payload):
    source = json.loads(payload, object_pairs_hook=pairs, parse_constant=reject_constant)
    if not isinstance(source, dict) or source.get("event_type") != "alert" or not isinstance(source.get("alert"), dict):
        raise ValueError("unsupported EVE event type")
    verdict = source.get("verdict")
    if not isinstance(verdict, dict) or verdict.get("action") not in ("pass", "drop"):
        raise ValueError("explicit final pass/drop verdict required; alert.action is not final verdict")
    result = {"eve":source, "timestamp":source.get("timestamp"), "verdict_action":verdict["action"],
              "source_ip":source.get("src_ip"), "destination_ip":source.get("dest_ip"), "proto":source.get("proto")}
    for key in ("source_ip", "destination_ip"):
        ip_address(result[key])
        if not isinstance(result[key], str):
            raise ValueError("IP field must be a string")
    if not isinstance(result["timestamp"], str) or not isinstance(result["proto"], str):
        raise ValueError("timestamp and protocol must be strings")
    for src,dst in (("src_port","source_port"),("dest_port","destination_port")):
        if src in source:
            if type(source[src]) is not int or not 0 <= source[src] <= 65535:
                raise ValueError("invalid EVE port")
            result[dst] = source[src]
    return result

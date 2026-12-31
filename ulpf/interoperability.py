"""Versioned, offline network-decision projections; the UES remains authoritative."""
from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
from hashlib import sha256
from ipaddress import ip_address
import json
import re
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from pydantic import ValidationError

from .models import UniversalEvent

CONTRACTS = Path(__file__).resolve().parents[1] / "contracts"
PROFILES = {
    "ecs": {"target_version": "8.17.0", "profile_version": "1.0.0", "schema": "ecs_network_decision.v1.schema.json"},
    "ocsf": {"target_version": "1.3.0", "profile_version": "1.0.0", "schema": "ocsf_network_decision.v1.schema.json"},
}
FORMATS = FormatChecker()


@FORMATS.checks("ip", raises=ValueError)
def _ip(value):
    if isinstance(value, str):
        ip_address(value)
    return True


@FORMATS.checks("date-time", raises=ValueError)
def _rfc3339(value):
    if not isinstance(value, str):
        return True
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})", value):
        return False
    return datetime.fromisoformat(value.replace("Z", "+00:00")).utcoffset() is not None


# UES v0.1 accepts timezone-aware ISO-8601 (including compact offsets);
# RFC3339 is required on the exported ECS projection.
UES_FORMATS = FormatChecker()


@UES_FORMATS.checks("ip", raises=ValueError)
def _ues_ip(value):
    return _ip(value)


@UES_FORMATS.checks("date-time", raises=ValueError)
def _ues_datetime(value):
    if not isinstance(value, str):
        return True
    return datetime.fromisoformat(value.replace("Z", "+00:00")).utcoffset() is not None


class SchemaViolation(ValueError):
    """Safe, field-level validation issue (no raw evidence in API errors)."""


@lru_cache(maxsize=3)
def _validator(filename: str):
    schema = json.loads((CONTRACTS / filename).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    # No remote schema references; all checked-in schemas are self-contained.
    return Draft202012Validator(schema, format_checker=UES_FORMATS if filename == "universal_event.schema.json" else FORMATS)


def _check_schema(data, filename):
    error = next(_validator(filename).iter_errors(data), None)
    if error:
        path = ".".join(str(part) for part in error.absolute_path) or "$"
        raise SchemaViolation(f"{filename}: {path} failed {error.validator}")


def _validate_hash(event: UniversalEvent) -> None:
    if sha256(event.raw.payload.encode("utf-8")).hexdigest() != event.raw.sha256:
        raise SchemaViolation("UES: raw.sha256 does not match payload")


def validate_ingested_ues(event: UniversalEvent) -> dict:
    """Serialize the strict UES model and check raw integrity on the hot path.

    Its typed fields, ID/hash patterns, IP/port/time validators and confidence
    bounds enforce the canonical contract. The independent JSON Schema
    validator runs against persisted events at inspection and export, avoiding
    interpreting the same schema twice for every incoming record.
    """
    _validate_hash(event)
    return event.model_dump(mode="json", by_alias=True, exclude_none=True)


def validate_ues(data: dict) -> UniversalEvent:
    _check_schema(data, "universal_event.schema.json")
    try:
        event = UniversalEvent.model_validate(data, strict=True)
    except ValidationError as exc:
        path = ".".join(str(part) for part in exc.errors()[0]["loc"])
        raise SchemaViolation(f"UES: invalid {path}") from exc
    _validate_hash(event)
    return event


def validate_projection(data: dict, target: str) -> None:
    if target not in PROFILES:
        raise SchemaViolation("unsupported target schema")
    _check_schema(data, PROFILES[target]["schema"])
    if target == "ecs":
        evidence = data["ulpf"]
        raw = data["event"]["original"]
        action = data["event"]["action"]
        if data["event"]["id"] != evidence["event_id"] or evidence["original_event"].get("action") != action.upper():
            raise SchemaViolation("ECS: inconsistent event identity/action provenance")
        if data["event"]["type"] != ["allowed" if action == "allow" else "denied"]:
            raise SchemaViolation("ECS: event.type conflicts with event.action")
    else:
        evidence = data["unmapped"]["ulpf"]
        raw = data["raw_data"]
        if evidence["original_event"].get("action") != ("ALLOW" if data["action_id"] == 1 else "DENY"):
            raise SchemaViolation("OCSF: inconsistent action provenance")
        connection = data.get("connection_info")
        if connection and {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58}[connection["protocol_name"]] != connection["protocol_num"]:
            raise SchemaViolation("OCSF: inconsistent protocol number/name")
        if data["type_uid"] != data["class_uid"] * 100 + data["activity_id"]:
            raise SchemaViolation("OCSF: inconsistent class/activity/type UID")
    if sha256(raw.encode("utf-8")).hexdigest() != evidence["raw_sha256"]:
        raise SchemaViolation("projection: raw SHA-256 does not match original evidence")


def project(data: dict, target: str) -> dict:
    """Reject unrepresentable events rather than invent endpoint/action values."""
    if target not in PROFILES:
        raise SchemaViolation("unsupported target schema")
    event = validate_ues(data)
    if event.event.category != "network" or event.event.type != "connection" or event.event.action not in {"ALLOW", "DENY"}:
        raise SchemaViolation("network-decision profile requires network connection and ALLOW/DENY")
    if not event.source.ip or not event.destination.ip:
        raise SchemaViolation("network-decision profile requires source and destination IP")
    dt = datetime.fromisoformat(event.timestamp.replace("Z", "+00:00")).astimezone(timezone.utc)
    transport = event.network.transport
    evidence = {
        "profile_version": PROFILES[target]["profile_version"],
        "event_id": event.event_id,
        "raw_event_id": event.raw.event_id,
        "raw_sha256": event.raw.sha256,
        "provenance": event.provenance.model_dump(mode="json", exclude_none=True),
        "extensions": event.extensions,
        # Keep UES fields whose taxonomy differs across target schemas.
        "original_event": event.event.model_dump(mode="json", exclude_none=True),
        "original_timestamp": event.timestamp,
        "original_observer": event.observer.model_dump(mode="json", exclude_none=True),
        "original_network": event.network.model_dump(mode="json", exclude_none=True),
    }
    source = event.source.model_dump(exclude_none=True)
    destination = event.destination.model_dump(exclude_none=True)
    allow = event.event.action == "ALLOW"
    if target == "ecs":
        out = {
            "@timestamp": dt.isoformat().replace("+00:00", "Z"),
            "ecs": {"version": PROFILES[target]["target_version"]},
            "event": {"id": event.event_id, "kind": "event", "category": ["network"],
                      "type": ["allowed" if allow else "denied"], "action": event.event.action.lower(),
                      "original": event.raw.payload},
            "source": source, "destination": destination,
            "observer": {"vendor": event.observer.vendor, "product": event.observer.product},
            "ulpf": evidence,
        }
        if event.observer.name:
            out["observer"]["name"] = event.observer.name
        network = {}
        if transport:
            network["transport"] = transport.lower()
        if event.network.application:
            network["application"] = event.network.application.lower()
        if network:
            out["network"] = network
    else:
        # Class 4001 Network Activity; activity 0 (Unknown), because a
        # generic allow/deny record does not prove connection lifecycle stage.
        # security_control profile supplies action_id: Allowed=1, Denied=2.
        # No cross-taxonomy severity guess: preserve original in unmapped.
        delta = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
        ms = delta.days * 86_400_000 + delta.seconds * 1000 + delta.microseconds // 1000
        out = {
            "category_uid": 4, "class_uid": 4001, "activity_id": 0, "type_uid": 400100,
            "severity_id": 0, "action_id": 1 if allow else 2, "time": ms,
            "metadata": {"version": PROFILES[target]["target_version"], "profiles": ["security_control"],
                         "product": {"vendor_name": event.observer.vendor, "name": event.observer.product}},
            "src_endpoint": source, "dst_endpoint": destination,
            "raw_data": event.raw.payload, "unmapped": {"ulpf": evidence},
        }
        protocols = {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPV6": 58}
        if transport in protocols:
            out["connection_info"] = {"protocol_num": protocols[transport], "protocol_name": transport.lower()}
    validate_projection(out, target)
    return out

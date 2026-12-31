"""Trusted, versioned structured parser used by Phase 4 and generated plugins.

No executable content from logs or operator-supplied regex. Keep this module
self-contained: its exact source is copied into approved plugin directories.
"""
from __future__ import annotations

import json

import re
import shlex
from typing import Any

KEY = re.compile(r"[@A-Za-z_][@A-Za-z0-9_.-]{0,255}\Z", re.ASCII)
MAX_FIELDS = 128
MAX_DEPTH = 6
MAX_BYTES = 65536


def _pairs(items):
    out = {}
    for key, value in items:
        if key in out:
            raise ValueError("duplicate JSON field")
        out[key] = value
    return out


def _reject_constant(value):
    raise ValueError("non-finite JSON number")


def _flatten(obj: dict, result: dict, prefix: str = "", depth: int = 0):
    if depth > MAX_DEPTH:
        raise ValueError("nested JSON depth exceeds limit")
    for key, value in obj.items():
        if not isinstance(key, str) or not KEY.fullmatch(key):
            raise ValueError("unsupported structured field name")
        path = f"{prefix}.{key}" if prefix else key
        if len(path) > 256 or path in result:
            raise ValueError("ambiguous or oversized structured field path")
        if isinstance(value, dict) and value:
            _flatten(value, result, path, depth+1)
        else:
            if len(result) >= MAX_FIELDS:
                raise ValueError("too many structured fields")
            result[path] = value


def parse_structured(payload: str) -> tuple[str, dict[str, Any]]:
    """Accept a JSON object or fully structured, shlex-style key=value line.

    Reject duplicate keys, ambiguous flattened paths, trailing free text, and
    non-finite numbers. Nested objects become dotted leaf fields; arrays and
    null remain extensions, never inferred scalar values.
    """
    if not isinstance(payload,str) or len(payload.encode("utf-8")) > MAX_BYTES:
        raise ValueError("structured payload exceeds size limit")
    text = payload.strip()
    if not text:
        raise ValueError("empty payload")
    if text.startswith("{"):
        try:
            data = json.loads(text, object_pairs_hook=_pairs, parse_constant=_reject_constant)
            if not isinstance(data,dict) or not data:
                raise ValueError("nonempty JSON object required")
            # Reject exponent overflow and non-JSON values even inside arrays.
            json.dumps(data,allow_nan=False)
            fields = {}
            _flatten(data,fields)
            if not fields:
                raise ValueError("no structured fields")
            return "json",fields
        except (json.JSONDecodeError, RecursionError, OverflowError) as exc:
            raise ValueError("invalid or excessively nested JSON") from exc
    fields = {}
    try:
        words = shlex.split(text, comments=False, posix=True)
    except ValueError as exc:
        raise ValueError("invalid quoted key=value payload") from exc
    if not words or len(words)>MAX_FIELDS:
        raise ValueError("invalid number of key=value fields")
    for token in words:
        key,sep,value = token.partition("=")
        if not sep or not KEY.fullmatch(key) or key in fields or not value:
            raise ValueError("invalid/duplicate key=value field or unstructured text")
        fields[key]=value
    return "key_value",fields


def validate_signature(signature: dict) -> None:
    if not isinstance(signature,dict) or set(signature)!={"format","identity_key","identity_value","required_fields"}:
        raise ValueError("invalid structured signature shape")
    if signature["format"] not in {"json","key_value"}:
        raise ValueError("unsupported structured signature format")
    key,value,fields=(signature[k] for k in ("identity_key","identity_value","required_fields"))
    if not isinstance(key,str) or len(key)>256 or not KEY.fullmatch(key):
        raise ValueError("invalid signature identity key")
    if not isinstance(value,str) or not value.strip() or len(value)>128 or any(ord(c)<32 for c in value):
        raise ValueError("invalid signature identity value")
    if (not isinstance(fields,list) or not 2<=len(fields)<=MAX_FIELDS
            or any(not isinstance(f,str) or not KEY.fullmatch(f) for f in fields)
            or len(set(fields))!=len(fields) or key not in fields):
        raise ValueError("invalid signature required fields")


def signature_matches(signature: dict, payload: str) -> bool:
    validate_signature(signature)
    try:
        format_hint, fields = parse_structured(payload)
    except (ValueError, TypeError, UnicodeError):
        return False
    return (format_hint==signature["format"] and
            all(key in fields for key in signature["required_fields"]) and
            type(fields.get(signature["identity_key"])) is str and
            fields[signature["identity_key"]]==signature["identity_value"])


def parse(payload: str) -> dict:
    return parse_structured(payload)[1]

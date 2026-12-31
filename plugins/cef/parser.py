from __future__ import annotations

import re

KEY_RE = re.compile(r"(?:^|\s)([A-Za-z][A-Za-z0-9_.-]*)=")


def _header(text: str) -> tuple[list[str], str]:
    fields, chars = [], []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            i += 1
            if i >= len(text) or text[i] not in "\\|":
                raise ValueError("invalid CEF header escape")
            chars.append(text[i])
        elif ch == "|":
            fields.append("".join(chars))
            chars = []
            if len(fields) == 7:
                return fields, text[i + 1:]
        else:
            chars.append(ch)
        i += 1
    raise ValueError("malformed CEF header")


def _unescape(value: str) -> str:
    lookup = {"\\": "\\", "=": "=", "n": "\n", "r": "\r"}
    return re.sub(r"\\([\\=nr])", lambda m: lookup[m.group(1)], value)


def _parse_extensions(text: str) -> dict[str, str]:
    matches = list(KEY_RE.finditer(text))
    if text.strip() and (not matches or text[:matches[0].start()].strip()):
        raise ValueError("malformed CEF extension")
    values = {}
    for i, match in enumerate(matches):
        key = match.group(1)
        if key in values:
            raise ValueError("duplicate CEF extension key")
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        values[key] = _unescape(text[match.end():end].strip())
    return values


def parse(payload: str) -> dict[str, object]:
    marker = payload.find("CEF:")
    if marker < 0:
        raise ValueError("CEF header not found")
    fields, extension = _header(payload[marker + 4:])
    version, vendor, product, device_version, signature_id, name, severity = fields
    if version not in {"0", "1"} or not vendor or not product:
        raise ValueError("unsupported CEF header")
    parsed = dict(timestamp=payload[:marker].strip(), cef_version=version,
                  device_vendor=vendor, device_product=product, device_version=device_version,
                  signature_id=signature_id, name=name, severity=severity)
    ext = _parse_extensions(extension)
    if set(parsed) & set(ext):
        raise ValueError("CEF extension collides with header")
    parsed.update(ext)
    return parsed

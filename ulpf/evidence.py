"""Byte-exact evidence for accepted UTF-8 file ingestion.

Offsets count bytes in the uploaded body, not Python characters. Blank lines
and line separators remain in the file vault even when they are not events.
"""
from __future__ import annotations

from dataclasses import dataclass

from .errors import InvalidPayloadError


@dataclass(frozen=True)
class EventFrame:
    payload: str
    start_byte: int
    end_byte: int
    frame_end_byte: int


@dataclass(frozen=True)
class FileEvidence:
    content: bytes
    split_lines: bool
    frames: tuple[EventFrame, ...]


def frame_utf8_file(content: bytes, *, split_lines: bool = True) -> FileEvidence:
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidPayloadError("file body must be UTF-8 text") from exc
    if not text.strip():
        raise InvalidPayloadError("no log events found")

    if not split_lines:
        return FileEvidence(content, False, (EventFrame(text, 0, len(content), len(content)),))

    frames: list[EventFrame] = []
    offset = 0
    # Both lists follow the same splitlines semantics as the V1 API.
    for segment, payload in zip(text.splitlines(keepends=True), text.splitlines(), strict=True):
        frame_end = offset + len(segment.encode("utf-8"))
        if payload.strip():
            frames.append(EventFrame(payload, offset, offset + len(payload.encode("utf-8")), frame_end))
        offset = frame_end
    if not frames:
        raise InvalidPayloadError("no log events found")
    return FileEvidence(content, True, tuple(frames))

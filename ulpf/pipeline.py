from __future__ import annotations

import json
from uuid import uuid4

from pydantic import ValidationError

from .errors import ULPFError
from .evidence import FileEvidence, frame_utf8_file
from .mapper import map_event
from .intelligent_onboarding import valid_value
from .interoperability import validate_ingested_ues
from .models import DetectionAttempt, ProcessResult, UniversalEvent
from .registry import PluginRegistry
from .storage import SQLiteStore, StoredEvent, QuarantinedEvent, TerminalEvent
from .security import SecurityLimits


class CoreEngine:
    def __init__(self, store: SQLiteStore, registry: PluginRegistry, *, commit_batch_size: int = 128):
        if not 1 <= commit_batch_size <= 10_000:
            raise ValueError("commit_batch_size must be between 1 and 10000")
        self.store = store
        self.registry = registry
        self.security_limits = SecurityLimits.from_env()
        self.commit_batch_size = commit_batch_size

    def _prepare(self, raw: dict) -> tuple[ProcessResult, TerminalEvent]:
        """Parse a committed receipt without opening a database transaction."""
        raw_id = raw["raw_event_id"]
        payload = raw["payload"]
        detection_report: list[DetectionAttempt] | None = None

        def quarantined(reason: str, message: str) -> tuple[ProcessResult, QuarantinedEvent]:
            details = json.dumps({
                "message": message,
                "detection_report": [item.model_dump(mode="json") for item in (detection_report or [])],
            }, sort_keys=True)
            return (
                ProcessResult(status="QUARANTINED", raw_event_id=raw_id, reason=reason,
                              detection_report=detection_report),
                QuarantinedEvent(raw_id, reason, details),
            )

        try:
            with self.registry.lock:
                detection, detection_report = self.registry.detect_with_report(payload)
                plugin = self.registry.resolve(detection.plugin_id) if detection else None
            if detection is None:
                if any("ambiguous top-confidence match" in a.failures for a in detection_report):
                    return quarantined("AMBIGUOUS_SOURCE", "multiple equally ranked plugins matched")
                return quarantined("UNKNOWN_SOURCE", "no deterministic plugin matched")

            # Only parser execution is guarded against unexpected plugin errors.
            # Infrastructure/storage failures are never converted to successful results.
            try:
                parsed = plugin.parser(payload)
            except (ULPFError, ValidationError, ValueError, TypeError):
                raise
            except Exception:
                return quarantined("PARSER_ERROR", "parser execution failed; review trusted plugin")
            if not isinstance(parsed, dict) or not parsed:
                raise ValueError("parser returned no source fields")

            if plugin.detection.get("structured_signature"):
                for source, rule in plugin.mappings.get("fields", {}).items():
                    if source not in parsed or not valid_value(rule["target"], parsed[source]):
                        raise ValueError("structured parser field failed typed validation")
            mapped, field_trace = map_event(parsed, plugin.mappings)
            event_id = f"evt_{uuid4().hex}"
            mapped["event_id"] = event_id
            mapped["raw"] = {
                "event_id": raw_id,
                "payload": payload,
                "sha256": raw["sha256"],
            }
            mapped["provenance"] = {
                "parser_id": plugin.id,
                "parser_version": plugin.manifest["version"],
                "mapping_version": plugin.mappings["mapping_version"],
                "detection_confidence": detection.confidence,
                "detection_evidence": detection.evidence,
                "field_trace": field_trace,
            }
            normalized_model = UniversalEvent.model_validate(mapped, strict=True)
            normalized = validate_ingested_ues(normalized_model)

            # Serialize before finalization; malformed non-serializable fields
            # are quarantined individually, never poison an entire write batch.
            terminal = StoredEvent(
                raw_event_id=raw_id,
                event_id=event_id,
                plugin_id=plugin.id,
                detection_json=json.dumps(detection.model_dump(mode="json"), sort_keys=True),
                parsed_json=json.dumps(parsed, sort_keys=True, allow_nan=False),
                normalized_json=json.dumps(normalized, sort_keys=True, allow_nan=False),
            )
            return ProcessResult(status="STORED", raw_event_id=raw_id,
                                 event_id=event_id, plugin_id=plugin.id), terminal
        except (ULPFError, ValidationError, ValueError, TypeError) as exc:
            return quarantined(exc.__class__.__name__.upper(), str(exc))

    def _process_committed(self, raw_events: list[dict]) -> list[ProcessResult]:
        results: list[ProcessResult] = []
        # Raw receipts are already durable. A failed terminal write leaves its
        # entire chunk in RECEIVED state; previously committed chunks survive.
        for offset in range(0, len(raw_events), self.commit_batch_size):
            prepared = [self._prepare(raw) for raw in raw_events[offset:offset + self.commit_batch_size]]
            self.store.finalize_batch([terminal for _, terminal in prepared])
            results.extend(result for result, _ in prepared)
        return results

    def process(self, payload: str) -> ProcessResult:
        self.security_limits.validate_payload(payload)
        return self._process_committed([self.store.create_raw(payload)])[0]

    def process_batch(self, payloads: list[str]) -> list[ProcessResult]:
        # Validate every input before any new receipt can be accepted.
        self.security_limits.validate_batch(payloads)
        _, raw_events = self.store.create_raw_batch(payloads)
        return self._process_committed(raw_events)

    def process_file(self, content: bytes, *, split_lines: bool = True) -> tuple[str, list[ProcessResult]]:
        self.security_limits.validate_file_bytes(content)
        evidence: FileEvidence = frame_utf8_file(content, split_lines=split_lines)
        payloads = [frame.payload for frame in evidence.frames]
        self.security_limits.validate_batch(payloads)
        file_id, raw_events = self.store.create_raw_batch(payloads, evidence=evidence)
        if file_id is None:  # Storage contract invariant.
            raise RuntimeError("file evidence receipt was not created")
        return file_id, self._process_committed(raw_events)

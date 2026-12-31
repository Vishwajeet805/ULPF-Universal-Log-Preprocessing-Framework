from __future__ import annotations

import json
import os
import time
from pathlib import Path
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, Header
from fastapi.responses import FileResponse, Response, JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware
from . import __version__
from pydantic import BaseModel, Field, StrictBool, field_validator

from .errors import ContractError, SecurityError, InvalidPayloadError
from .intelligent_onboarding import analyze_samples, prepare_candidate
from .onboarding import analyze_payload, preview_mapping, validate_configured_sample
from .pipeline import CoreEngine
from .interoperability import PROFILES, SchemaViolation, project
from .registry import PluginRegistry, evaluate_detection_rules
from .storage import SQLiteStore
from .security import SecurityLimits, RequestGuard
from .runtime import resolve_runtime
from .queue import DurableQueue, QueueWorkers, QueueConflict, QueueCapacity, QueueNotFound
from .collectors import CollectorManager, CollectorError
from .siem import SiemExport, ExportError
from .rbac import PasswordDirectory
from .forensics import ForensicLedger
from .retention import RetentionManager


class PasteRequest(BaseModel):
    payload: str = Field(min_length=1)


class BatchRequest(BaseModel):
    payloads: list[str] = Field(min_length=1, max_length=10000)


class PluginStateRequest(BaseModel):
    enabled: bool


class OnboardingAnalyzeRequest(BaseModel):
    payload: str = Field(min_length=1)


class OnboardingPreviewRequest(BaseModel):
    payload: str = Field(min_length=1)
    mappings: dict[str, str]
    vendor: str = Field(default="Unknown", min_length=1, max_length=100)
    product: str = Field(default="Unknown", min_length=1, max_length=100)
    plugin_id: str = Field(default="draft_plugin", min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")


class OnboardingDraftRequest(OnboardingPreviewRequest):
    pass


class DraftTestRequest(BaseModel):
    payload: str = Field(min_length=1)
    detection_rules: dict[str, Any] | None = None


class DraftRegisterRequest(BaseModel):
    detection_rules: dict[str, Any] | None = None
    fixtures: list[str] | None = Field(default=None, max_length=100)


class HostedDraftTestRequest(DraftTestRequest):
    draft: OnboardingDraftRequest


class HostedRegistrationRequest(DraftRegisterRequest):
    draft: OnboardingDraftRequest
    draft_id: str | None = Field(default=None, max_length=100)


class OnboardingFixtureValidationRequest(BaseModel):
    payloads: list[str] = Field(min_length=1, max_length=100)
    mappings: dict[str, str]
    vendor: str = Field(default="Unknown", min_length=1, max_length=100)
    product: str = Field(default="Unknown", min_length=1, max_length=100)
    plugin_id: str = Field(default="draft_plugin", min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")


class DiscoveryRequest(BaseModel):
    samples: list[str] = Field(min_length=1, max_length=100)


class IntelligentCandidateRequest(BaseModel):
    training: list[str] = Field(min_length=2, max_length=30)
    holdout: list[str] = Field(min_length=1, max_length=20)
    negatives: list[str] = Field(min_length=2, max_length=30)
    plugin_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    vendor: str = Field(min_length=1, max_length=100)
    product: str = Field(min_length=1, max_length=100)
    identity_key: str = Field(min_length=1, max_length=256)
    mappings: dict[str, str] = Field(min_length=1, max_length=16)


class IntelligentApprovalRequest(BaseModel):
    approved: StrictBool

    @field_validator("approved")
    @classmethod
    def explicit_approval(cls, value):
        if value is not True:
            raise ValueError("explicit approval is required")
        return value

    spec_fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")


class NetworkCollectorRequest(BaseModel):
    collector_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,48}$")
    kind: str = Field(pattern=r"^(tcp|udp|tls)$")
    host: str = Field(default="127.0.0.1", max_length=15)
    port: int = Field(default=5514, ge=0, le=65535)
    framing: str = Field(default="newline", pattern=r"^(newline|octet)$")


class FileCollectorRequest(BaseModel):
    collector_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,48}$")
    path: str = Field(min_length=1, max_length=240)
    reset_checkpoint: StrictBool = False


class VersionCreateRequest(BaseModel):
    bump_type: str = Field(pattern=r"^(patch|minor|major)$")
    release_notes: str = Field(default="", max_length=4000)


class RetentionPolicyRequest(BaseModel):
    days: int = Field(ge=1,le=3650,strict=True)


class RetentionHoldRequest(BaseModel):
    kind: str = Field(pattern=r"^(raw|file)$")
    record_id: str = Field(min_length=1,max_length=100)
    reason: str | None = Field(default=None,max_length=200)
    release: StrictBool = False


def create_app(db_path: str | None = None, plugin_root: str | None = None) -> FastAPI:
    package_root = Path(__file__).resolve().parent.parent
    runtime = resolve_runtime(package_root, db_path, plugin_root)
    store = SQLiteStore(runtime.db)
    registry = PluginRegistry(runtime.plugins)
    engine = CoreEngine(store, registry)
    security_limits = SecurityLimits.from_env()
    static_dir = Path(__file__).resolve().parent / "static"
    datasets_dir = package_root / "datasets"

    # Serverless demo state is ephemeral; do not advertise durable background work there.
    queue = None if runtime.temporary else DurableQueue(store, engine)
    workers = QueueWorkers(queue) if queue is not None else None
    collectors = CollectorManager(queue, Path(os.environ.get("ULPF_COLLECTOR_FILE_ROOT", str(runtime.db.parent / "collector-inputs")))) if queue else None
    siem = SiemExport(store, runtime.db.parent / "siem-outbox") if queue else None

    ledger = ForensicLedger(store) if queue else None
    retention = RetentionManager(store, ledger) if ledger else None
    directory = PasswordDirectory(os.environ["ULPF_RBAC_FILE"]) if os.getenv("ULPF_RBAC_FILE") else None

    @asynccontextmanager
    async def lifespan(_app):
        if workers:
            workers.start()
        try:
            yield
        finally:
            if collectors:
                await run_in_threadpool(collectors.stop_all)
            if workers:
                await run_in_threadpool(workers.stop)

    app = FastAPI(
        lifespan=lifespan,
        title="ULPF V2",
        version=__version__,
        description="Vendor-neutral security log preprocessing and evidence-preserving normalization; release candidate.",
    )
    app.add_middleware(RequestGuard, limits=security_limits,
                       username=os.getenv("ULPF_OPERATOR_USERNAME", "operator"),
                       password=os.getenv("ULPF_OPERATOR_PASSWORD"),
                       require_auth=bool(os.getenv("VERCEL")) or os.getenv("ULPF_REQUIRE_AUTH") == "1",
                       directory=directory, audit=store.record_audit if ledger else None)
    # Outer guard enabled by the portable launcher. Remote deployments need
    # their own authenticated HTTPS proxy and host policy.
    local_host_guard = os.getenv("ULPF_LOCAL_HOST_GUARD") == "1"
    if local_host_guard:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"], www_redirect=False)
    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        # Never echo raw log input (including malformed Unicode) in an error.
        return JSONResponse(status_code=422, content={"detail": [
            {"loc": list(error["loc"]), "msg": error["msg"], "type": error["type"]}
            for error in exc.errors()
        ]})

    app.state.runtime = runtime
    app.state.store = store
    app.state.registry = registry
    app.state.engine = engine
    app.state.queue = queue
    app.state.queue_workers = workers
    app.state.collectors = collectors
    app.state.siem = siem
    app.state.forensics = ledger
    app.state.retention = retention

    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=static_dir), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(static_dir / "index.html")

    @app.get("/health")
    def health() -> dict[str, object]:
        return {
            "status": "ok",
            "plugins": len(registry.plugins),
            "phase": 6,
            "version": __version__,
            "local_host_guard": local_host_guard,
            "forensic_ledger": ledger is not None,
            "rbac_configured": directory is not None,
            "offline_core": True,
            "durable_queue": queue is not None,
            "live_collectors": collectors is not None,
            "siem_cursor_exports": siem is not None,
            "queue_workers": sum(t.is_alive() for t in workers.threads) if workers else 0,
            "runtime_mode": runtime.mode,
            "temporary_state": runtime.temporary,
            "authoring_assistance": "RULE_BASED_OFFLINE",
            "ai_required": False,
            "security_limits": {
                "max_event_bytes": security_limits.max_event_bytes,
                "max_file_bytes": security_limits.max_file_bytes,
                "max_batch_events": security_limits.max_batch_events,
                "max_batch_bytes": security_limits.max_batch_bytes,
            },
        }

    def require_persistent(service):
        if service is None:
            raise HTTPException(409, "Requires persistent local runtime")
        return service

    @app.get("/api/v3/security/session")
    def session(request: Request):
        return {**request.state.principal, "forensics_available":ledger is not None}

    @app.get("/api/v3/forensics/status")
    def forensic_status():
        return require_persistent(ledger).seal_status()

    @app.get("/api/v3/forensics/verify")
    def forensic_verify(limit: int = Query(50000,ge=1,le=50000)):
        return require_persistent(ledger).verify(limit)

    @app.get("/api/v3/forensics/checkpoint")
    def forensic_checkpoint():
        try:
            return require_persistent(ledger).checkpoint()
        except ValueError as exc:
            raise HTTPException(409,str(exc)) from exc

    @app.post("/api/v3/forensics/checkpoint/verify")
    def forensic_verify_checkpoint(anchor: dict[str,Any]):
        try:
            return require_persistent(ledger).verify(anchor=anchor)
        except (ValueError,TypeError,UnicodeError) as exc:
            raise HTTPException(422,"Invalid checkpoint") from exc

    @app.get("/api/v3/retention/policy")
    def retention_policy():
        return require_persistent(retention).policy()

    @app.post("/api/v3/retention/policy")
    def retention_set_policy(body: RetentionPolicyRequest):
        return require_persistent(retention).policy(body.days)

    @app.get("/api/v3/retention/review")
    def retention_review(limit: int = Query(100,ge=1,le=500)):
        return require_persistent(retention).review(limit)

    @app.post("/api/v3/retention/hold")
    def retention_hold(body: RetentionHoldRequest):
        try:
            return require_persistent(retention).hold(body.kind,body.record_id,body.reason,body.release)
        except ValueError as exc:
            raise HTTPException(400,str(exc)) from exc

    @app.get("/api/v3/retention/archive")
    def retention_archive(limit: int = Query(20,ge=1,le=50)):
        try:
            body=require_persistent(retention).archive(limit)
            return JSONResponse(body,headers={"Content-Disposition":'attachment; filename="ulpf-retention-archive.json"'})
        except ValueError as exc:
            raise HTTPException(409,str(exc)) from exc

    @app.get("/api/v1/overview")
    def overview() -> dict[str, object]:
        data = store.overview()
        data["active_plugins"] = len(registry.plugins)
        data["offline_core"] = True
        data["throughput_label"] = "Last local ingestion measurement (not a benchmark)"
        benchmark_path = package_root / "reports" / "phase4_benchmark.json"
        if benchmark_path.exists():
            try:
                benchmark = json.loads(benchmark_path.read_text(encoding="utf-8"))
                data["published_benchmark"] = {
                    "events_per_sec": benchmark.get("events_per_sec"),
                    "p50_ms": benchmark.get("latency_ms", {}).get("p50"),
                    "p95_ms": benchmark.get("latency_ms", {}).get("p95"),
                    "failure_rate": benchmark.get("failure_rate"),
                    "events": benchmark.get("events"),
                    "generated_at": benchmark.get("generated_at"),
                    "label": "Reproducible local single-process benchmark",
                }
            except (json.JSONDecodeError, OSError):
                data["published_benchmark"] = None
        else:
            data["published_benchmark"] = None
        return data

    @app.get("/api/v1/plugins")
    def plugins() -> list[dict[str, object]]:
        return registry.list_plugins()

    @app.patch("/api/v1/plugins/{plugin_id}/state")
    def plugin_state(plugin_id: str, body: PluginStateRequest) -> dict[str, object]:
        try:
            before = registry.plugin_summary(plugin_id)["enabled"]
            result = registry.set_enabled(plugin_id, body.enabled)
            store.record_audit(
                actor="local_operator",
                action="PLUGIN_STATE_CHANGED",
                object_type="plugin",
                object_id=plugin_id,
                details={"before": before, "after": body.enabled, "scope": "runtime"},
            )
            return result
        except ContractError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/v1/plugins/{plugin_id}/versions")
    def plugin_versions(plugin_id: str) -> dict[str, object]:
        try:
            return registry.list_versions(plugin_id)
        except ContractError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/v1/plugins/{plugin_id}/versions")
    def create_plugin_version(plugin_id: str, body: VersionCreateRequest) -> dict[str, object]:
        try:
            result = registry.create_version(plugin_id, body.bump_type, body.release_notes)
            store.record_audit(
                actor="local_operator",
                action="PARSER_VERSION_CREATED",
                object_type="plugin",
                object_id=plugin_id,
                details={
                    "previous_version": result["previous_version"],
                    "new_version": result["new_version"],
                    "bump_type": result["bump_type"],
                    "release_notes": result["release_notes"],
                },
            )
            return {
                "version": result["new_version"],
                "previous_version": result["previous_version"],
                "message": f"Version {result['new_version']} created and activated.",
            }
        except ContractError as exc:
            error_code = 409 if "already exists" in str(exc) else (400 if "invalid" in str(exc).lower() else 500)
            raise HTTPException(status_code=error_code, detail=str(exc)) from exc

    @app.post("/api/v1/plugins/{plugin_id}/versions/{version}/activate")
    def activate_plugin_version(plugin_id: str, version: str) -> dict[str, object]:
        try:
            result = registry.activate_version(plugin_id, version)
            store.record_audit(
                actor="local_operator",
                action="PARSER_VERSION_ACTIVATED",
                object_type="plugin",
                object_id=plugin_id,
                details={
                    "before": result["before"],
                    "after": result["after"],
                },
            )
            return {
                "version": version,
                "message": f"Activated {plugin_id} v{version}.",
            }
        except ContractError as exc:
            error_code = 404 if "not found" in str(exc) else (400 if "invalid" in str(exc).lower() else 500)
            raise HTTPException(status_code=error_code, detail=str(exc)) from exc

    @app.post("/api/v1/plugins/{plugin_id}/versions/{version}/rollback")
    def rollback_plugin_version(plugin_id: str, version: str) -> dict[str, object]:
        try:
            result = registry.rollback_version(plugin_id, version)
            store.record_audit(
                actor="local_operator",
                action="PARSER_VERSION_ROLLBACK",
                object_type="plugin",
                object_id=plugin_id,
                details={
                    "before": result["before"],
                    "after": result["after"],
                },
            )
            return {
                "version": version,
                "message": f"Rolled back {plugin_id} to v{version}.",
            }
        except ContractError as exc:
            error_code = 404 if "not found" in str(exc) else (400 if "invalid" in str(exc).lower() else 500)
            raise HTTPException(status_code=error_code, detail=str(exc)) from exc

    @app.get("/api/v1/plugins/{plugin_id}/versions/{version}")
    def get_plugin_version(plugin_id: str, version: str) -> dict[str, object]:
        try:
            return registry.get_version_details(plugin_id, version)
        except ContractError as exc:
            error_code = 404 if "not found" in str(exc) else (400 if "invalid" in str(exc).lower() else 500)
            raise HTTPException(status_code=error_code, detail=str(exc)) from exc

    def _record(source: str, payloads: list[str]):
        try:
            security_limits.validate_batch(payloads)
        except SecurityError as exc:
            raise HTTPException(status_code=400 if isinstance(exc, InvalidPayloadError) else 413, detail=str(exc)) from exc
        started = time.perf_counter()
        results = engine.process_batch(payloads)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        store.record_processing_metric(source=source, batch_size=len(payloads), elapsed_ms=elapsed_ms)
        return results

    @app.post("/api/v1/ingest/paste")
    def ingest_paste(body: PasteRequest) -> dict[str, object]:
        return _record("paste", [body.payload])[0].model_dump(mode="json")

    @app.post("/api/v1/ingest/batch")
    def ingest_batch(body: BatchRequest) -> list[dict[str, object]]:
        return [item.model_dump(mode="json") for item in _record("batch", body.payloads)]

    @app.post("/api/v1/ingest/file")
    async def ingest_file(
        request: Request, response: Response,
        split_lines: bool = Query(True, description="Treat each non-empty line as an event"),
    ) -> list[dict[str, object]]:
        body = await request.body()

        def process_file():
            started = time.perf_counter()
            try:
                file_id, results = engine.process_file(body, split_lines=split_lines)
            except SecurityError as exc:
                raise HTTPException(status_code=400 if isinstance(exc, InvalidPayloadError) else 413, detail=str(exc)) from exc
            store.record_processing_metric(source="file", batch_size=len(results),
                                           elapsed_ms=(time.perf_counter() - started) * 1000)
            return file_id, results

        file_id, results = await run_in_threadpool(process_file)
        response.headers["X-ULPF-File-ID"] = file_id
        return [item.model_dump(mode="json") for item in results]

    def get_queue() -> DurableQueue:
        if queue is None:
            raise HTTPException(status_code=503, detail="durable queue is only available in persistent local runtime")
        return queue

    def queue_action(action, *args, **kwargs):
        try:
            return action(*args, **kwargs)
        except QueueConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except QueueCapacity as exc:
            raise HTTPException(status_code=429, detail=str(exc), headers={"Retry-After":"5"}) from exc
        except QueueNotFound as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except SecurityError as exc:
            raise HTTPException(status_code=400 if isinstance(exc, InvalidPayloadError) else 413, detail=str(exc)) from exc

    @app.post("/api/v2/queue/batch", status_code=202)
    def enqueue_batch(body: BatchRequest, response: Response,
                      idempotency_key: str | None = Header(None, alias="Idempotency-Key")):
        receipt = queue_action(get_queue().submit_batch, body.payloads, key=idempotency_key)
        response.headers["Location"] = f"/api/v2/queue/requests/{receipt['request_id']}"
        return receipt

    @app.post("/api/v2/queue/file", status_code=202)
    async def enqueue_file(request: Request, response: Response,
                           split_lines: bool = Query(True),
                           idempotency_key: str | None = Header(None, alias="Idempotency-Key")):
        active_queue = get_queue()
        body = await request.body()
        receipt = await run_in_threadpool(queue_action, active_queue.submit_file, body,
                                          split_lines=split_lines, key=idempotency_key)
        response.headers["Location"] = f"/api/v2/queue/requests/{receipt['request_id']}"
        response.headers["X-ULPF-File-ID"] = receipt["file_id"]
        return receipt

    def local_collectors():
        if collectors is None:
            raise HTTPException(503, "live collectors require persistent local runtime")
        return collectors

    def local_siem():
        if siem is None:
            raise HTTPException(503, "SIEM export streams require persistent local runtime")
        return siem

    @app.get("/api/v2/collectors")
    def collector_status():
        return collectors.info() if collectors else {"available":False,"collectors":[]}

    @app.post("/api/v2/collectors/network", status_code=201)
    def start_network_collector(body: NetworkCollectorRequest):
        try:
            return local_collectors().start_network(body.collector_id,body.kind,body.host,body.port,body.framing)
        except CollectorError as exc:
            raise HTTPException(409,str(exc)) from exc

    @app.post("/api/v2/collectors/file", status_code=201)
    def start_file_collector(body: FileCollectorRequest):
        try:
            return local_collectors().start_file(body.collector_id,body.path,reset=body.reset_checkpoint)
        except (CollectorError, OSError) as exc:
            raise HTTPException(409,str(exc) if isinstance(exc,CollectorError) else "unable to open input file") from exc

    @app.post("/api/v2/collectors/{collector_id}/stop")
    def stop_collector(collector_id: str):
        try:
            return local_collectors().stop(collector_id)
        except KeyError as exc:
            raise HTTPException(404,"collector not found") from exc

    @app.get("/api/v2/collectors/{collector_id}/receipts")
    def collector_receipts(collector_id: str, limit: int = Query(50,ge=1,le=200)):
        return local_collectors().receipts(collector_id,limit)

    @app.get("/api/v2/siem/status")
    def siem_status():
        return {"available":True, **siem.status()} if siem else {"available":False}

    @app.get("/api/v2/siem/pull/{target}")
    def siem_pull(target: str, after: int = Query(0,ge=0,le=9223372036854775807), limit: int = Query(100,ge=1,le=100)):
        try:
            page = local_siem().page(target,after,limit)
            return Response(page["body"],media_type="application/x-ndjson",headers={
                "X-ULPF-Next-Cursor":str(page["next_cursor"]), "X-ULPF-Count":str(page["count"]),
                "X-ULPF-Has-More":str(page["has_more"]).lower(), "Cache-Control":"no-store"})
        except ExportError as exc:
            raise HTTPException(422,str(exc)) from exc

    @app.post("/api/v2/siem/spool/{target}")
    def siem_spool(target: str, limit: int = Query(100,ge=1,le=100)):
        try:
            return local_siem().spool(target,limit)
        except ExportError as exc:
            raise HTTPException(422,str(exc)) from exc
        except OSError as exc:
            raise HTTPException(503,"outbox write failed; pending batch retained") from exc

    @app.get("/api/v2/queue/stats")
    def queue_stats():
        data = get_queue().stats()
        data["live_workers"] = sum(t.is_alive() for t in workers.threads) if workers else 0
        return data

    @app.get("/api/v2/queue/requests")
    def queue_requests(limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0)):
        return get_queue().requests(limit,offset)

    @app.get("/api/v2/queue/requests/{request_id}")
    def queue_request(request_id: str):
        data = get_queue().request(request_id)
        if data is None:
            raise HTTPException(status_code=404, detail="request not found")
        return data

    @app.get("/api/v2/queue/requests/{request_id}/jobs")
    def queue_jobs(request_id: str, limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
        data = get_queue().jobs(request_id,limit,offset)
        if data is None:
            raise HTTPException(status_code=404, detail="request not found")
        return data

    @app.get("/api/v2/queue/jobs/{job_id}/attempts")
    def queue_attempts(job_id: str):
        data = get_queue().history(job_id)
        if data is None:
            raise HTTPException(status_code=404, detail="job not found")
        return data

    @app.get("/api/v2/queue/jobs/{job_id}/replays")
    def queue_replay_history(job_id: str):
        data = get_queue().replays(job_id)
        if data is None:
            raise HTTPException(status_code=404, detail="job not found")
        return data

    @app.post("/api/v2/queue/jobs/{job_id}/replay", status_code=202)
    def queue_replay(job_id: str):
        return queue_action(get_queue().replay,job_id)

    @app.get("/api/v1/evidence/files")
    def evidence_files(limit: int = Query(100, ge=1, le=1000)) -> list[dict[str, object]]:
        return store.list_file_evidence(limit=limit)

    @app.get("/api/v1/evidence/files/{file_id}")
    def evidence_file(file_id: str) -> dict[str, object]:
        evidence = store.read_file_evidence(file_id)
        if evidence is None:
            raise HTTPException(status_code=404, detail="file evidence not found")
        return evidence[0]

    @app.get("/api/v1/evidence/files/{file_id}/frames")
    def evidence_frames(file_id: str, limit: int = Query(100, ge=1, le=1000),
                        offset: int = Query(0, ge=0)) -> list[dict[str, object]]:
        frames = store.list_file_frames(file_id, limit=limit, offset=offset)
        if frames is None:
            raise HTTPException(status_code=404, detail="file evidence not found")
        return frames

    @app.get("/api/v1/evidence/files/{file_id}/content")
    def evidence_content(file_id: str) -> Response:
        evidence = store.read_file_evidence(file_id)
        if evidence is None:
            raise HTTPException(status_code=404, detail="file evidence not found")
        metadata, content = evidence
        if not metadata["integrity_ok"]:
            raise HTTPException(status_code=409, detail="file evidence integrity mismatch")
        return Response(content=content, media_type="application/octet-stream", headers={
            "Content-Disposition": "attachment; filename=ulpf-original.log",
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        })

    @app.get("/api/v1/evidence/pending")
    def evidence_pending(limit: int = Query(100, ge=1, le=1000),
                         offset: int = Query(0, ge=0)) -> list[dict[str, object]]:
        return store.list_pending(limit=limit, offset=offset)

    @app.get("/api/v1/demo/datasets")
    def demo_datasets() -> list[dict[str, str]]:
        return [
            {"id": "mixed", "label": "5-vendor sample batch (ALLOW + DENY)", "file": "judge_demo.log"},
            {"id": "phase3", "label": "Nine-source network decision sample (18 events)", "file": "v2_phase3_network_decisions.log"},
            {"id": "unknown", "label": "Unknown source sample", "file": "unknown/unknown_1.log"},
        ]

    @app.get("/api/v1/demo/datasets/{dataset_id}")
    def demo_dataset(dataset_id: str) -> dict[str, object]:
        mapping = {
            "mixed": datasets_dir / "judge_demo.log",
            "phase3": datasets_dir / "v2_phase3_network_decisions.log",
            "unknown": datasets_dir / "unknown" / "unknown_1.log",
        }
        path = mapping.get(dataset_id)
        if not path or not path.exists():
            raise HTTPException(status_code=404, detail="demo dataset not found")
        text = path.read_text(encoding="utf-8")
        return {
            "id": dataset_id,
            "payload": text,
            "events": [line for line in text.splitlines() if line.strip()],
            "synthetic": True,
            "label": "Sanitized/synthetic demo telemetry",
        }

    @app.get("/api/v1/events")
    def list_events(
        limit: int = Query(250, ge=1, le=1000),
        action: str | None = None,
        vendor: str | None = None,
        product: str | None = None,
        source_ip: str | None = None,
        destination_ip: str | None = None,
        protocol: str | None = None,
        category: str | None = None,
        plugin_id: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, object]]:
        return store.query_events(
            limit=limit,
            action=action,
            vendor=vendor,
            product=product,
            source_ip=source_ip,
            destination_ip=destination_ip,
            protocol=protocol,
            category=category,
            plugin_id=plugin_id,
            search=search,
        )

    @app.get("/api/v1/events/{event_id}")
    def get_event(event_id: str) -> dict[str, object]:
        event = store.get_event(event_id)
        if not event:
            raise HTTPException(status_code=404, detail="event not found")
        return event

    @app.get("/api/v1/events/{event_id}/inspect")
    def inspect_event(event_id: str) -> dict[str, object]:
        data = store.get_inspection(event_id)
        if not data:
            raise HTTPException(status_code=404, detail="event not found")
        return data

    @app.get("/api/v1/events/{event_id}/raw")
    def raw_from_event(event_id: str) -> dict[str, object]:
        event = store.get_event(event_id)
        if not event:
            raise HTTPException(status_code=404, detail="event not found")
        raw = store.get_raw(event["raw"]["event_id"])
        if not raw:
            raise HTTPException(status_code=404, detail="raw event not found")
        return raw

    @app.get("/api/v1/raw/{raw_event_id}")
    def get_raw(raw_event_id: str) -> dict[str, object]:
        raw = store.get_raw(raw_event_id)
        if not raw:
            raise HTTPException(status_code=404, detail="raw event not found")
        return raw

    @app.get("/api/v1/quarantine")
    def quarantine(limit: int = Query(100, ge=1, le=1000)) -> list[dict[str, object]]:
        return store.list_quarantine(limit)

    @app.get("/api/v1/export/ndjson")
    def export_ndjson(limit: int = Query(10000, ge=1, le=100000)) -> Response:
        events = store.export_events(limit)
        body = "".join(json.dumps(event, sort_keys=True) + "\n" for event in events)
        return Response(
            content=body,
            media_type="application/x-ndjson",
            headers={"Content-Disposition": "attachment; filename=ulpf-events.ndjson"},
        )

    @app.get("/api/v2/interoperability")
    def interoperability_profiles() -> dict:
        return {"profiles": PROFILES, "scope": "network connection decisions with both endpoint IPs",
                "canonical_schema": "UES v0.1", "validation": "local subset; not full standards certification"}

    def project_event(event: dict, target: str) -> dict:
        if target not in PROFILES:
            raise HTTPException(status_code=404, detail="unsupported interoperability target")
        try:
            projection = project(event, target)
            ref = event["raw"]
            receipt = store.get_raw(ref["event_id"])
            if not receipt or receipt["payload"] != ref["payload"] or receipt["sha256"] != ref["sha256"]:
                raise SchemaViolation("raw receipt does not match canonical event")
            return projection
        except SchemaViolation as exc:
            raise HTTPException(status_code=422, detail={"event_id": event.get("event_id"), "reason": str(exc)}) from exc
        except (ValueError, TypeError, OverflowError) as exc:
            raise HTTPException(status_code=422, detail={"event_id": event.get("event_id"), "reason": "event cannot be projected"}) from exc

    @app.get("/api/v2/events/{event_id}/project/{target}")
    def preview_projection(event_id: str, target: str) -> dict:
        event = store.get_event(event_id)
        if not event:
            raise HTTPException(status_code=404, detail="event not found")
        return project_event(event, target)

    @app.get("/api/v2/export/{target}/ndjson")
    def export_projection(target: str, limit: int = Query(1000, ge=1, le=1000)) -> Response:
        if target not in PROFILES:
            raise HTTPException(status_code=404, detail="unsupported interoperability target")
        # Materialize and validate every selected event before serving any bytes.
        # A single unprojectable record fails the export, never silently drops it.
        rows = [project_event(event, target) for event in store.export_events(limit)]
        body = "".join(json.dumps(row, sort_keys=True, allow_nan=False) + "\n" for row in rows)
        return Response(content=body, media_type="application/x-ndjson",
                        headers={"Content-Disposition": f"attachment; filename=ulpf-{target}.ndjson"})

    @app.get("/api/v1/audit")
    def audit(limit: int = Query(100, ge=1, le=1000)) -> list[dict[str, object]]:
        return store.list_audit(limit)

    def check_onboarding_samples(samples):
        try:
            security_limits.validate_batch(samples)
        except SecurityError as exc:
            raise HTTPException(status_code=400 if isinstance(exc, InvalidPayloadError) else 413, detail=str(exc)) from exc

    def intelligent_review(spec):
        check_onboarding_samples(spec["training"] + spec["holdout"] + spec["negatives"])
        try:
            controls = (datasets_dir / "v2_phase3_network_decisions.log").read_text(encoding="utf-8").splitlines()
            controls = [line for line in controls if line.strip()]
        except OSError as exc:
            raise HTTPException(503, "built-in onboarding controls unavailable") from exc
        if not controls:
            raise HTTPException(503, "built-in onboarding controls unavailable")
        try:
            review = prepare_candidate(spec, controls)
        except (ValueError, TypeError, ContractError) as exc:
            raise HTTPException(422, str(exc)) from exc
        conflicts = []
        if spec["plugin_id"] in registry._all_plugins:
            conflicts.append({"plugin_id": spec["plugin_id"], "reason": "id already exists"})
        for plugin_id, plugin in registry._all_plugins.items():
            if any(evaluate_detection_rules(plugin.detection, payload, plugin_id=plugin_id)["matched"]
                   for payload in spec["training"] + spec["holdout"]):
                conflicts.append({"plugin_id": plugin_id, "reason": "existing detector matches a positive fixture"})
        review["registry_conflicts"] = conflicts
        review["ready_for_review"] = review["ready_for_review"] and not conflicts
        return review

    def persistent_onboarding():
        if runtime.temporary:
            raise HTTPException(503, "candidate persistence and approval require the offline local runtime")

    @app.get("/api/v2/onboarding/demo")
    def intelligent_demo():
        try:
            return json.loads((datasets_dir / "v2_phase4_onboarding.json").read_text(encoding="utf-8"))
        except OSError as exc:
            raise HTTPException(503, "onboarding demo corpus unavailable") from exc

    @app.post("/api/v2/onboarding/discover")
    def intelligent_discover(body: DiscoveryRequest):
        check_onboarding_samples(body.samples)
        return analyze_samples(body.samples)

    @app.post("/api/v2/onboarding/candidates/preview")
    def intelligent_preview(body: IntelligentCandidateRequest):
        with registry.lock:
            return intelligent_review(body.model_dump())

    @app.post("/api/v2/onboarding/candidates", status_code=201)
    def intelligent_save(body: IntelligentCandidateRequest):
        persistent_onboarding()
        spec = body.model_dump()
        with registry.lock:
            review = intelligent_review(spec)
            if not review["ready_for_review"]:
                raise HTTPException(422, "candidate has not passed all review gates; inspect preview")
            candidate = store.save_intelligent_candidate(spec, review)
            store.record_audit(actor="local_operator", action="INTELLIGENT_CANDIDATE_CREATED",
                               object_type="onboarding_candidate", object_id=candidate["candidate_id"],
                               details={"plugin_id": spec["plugin_id"], "spec_fingerprint": review["spec_fingerprint"]})
            return candidate

    @app.get("/api/v2/onboarding/candidates")
    def intelligent_list(limit: int = Query(50, ge=1, le=200)):
        persistent_onboarding()
        return store.list_intelligent_candidates(limit)

    @app.get("/api/v2/onboarding/candidates/{candidate_id}")
    def intelligent_get(candidate_id: str):
        persistent_onboarding()
        candidate = store.get_intelligent_candidate(candidate_id)
        if not candidate:
            raise HTTPException(404, "candidate not found")
        return candidate

    @app.post("/api/v2/onboarding/candidates/{candidate_id}/approve")
    def intelligent_approve(candidate_id: str, body: IntelligentApprovalRequest):
        persistent_onboarding()
        with registry.lock:
            candidate = intelligent_get(candidate_id)
            if candidate["status"] != "DRAFT_REVIEW_REQUIRED":
                raise HTTPException(409, "candidate already registered")
            spec = candidate["spec"]
            review = intelligent_review(spec)
            if (body.spec_fingerprint != review["spec_fingerprint"] or
                    body.spec_fingerprint != candidate["review"]["spec_fingerprint"]):
                raise HTTPException(409, "candidate fingerprint mismatch; review the saved candidate")
            if not review["ready_for_review"]:
                raise HTTPException(409, "candidate no longer passes current registry and fixture gates")
            manifest = {"id": spec["plugin_id"], "version": "1.0.0", "vendor": spec["vendor"],
                        "product": spec["product"], "format": "structured_v1", "enabled": True,
                        "parser": {"file": "parser.py", "function": "parse"},
                        "detection": "detection.yaml", "mappings": "mappings.yaml"}
            try:
                registry.write_plugin(spec["plugin_id"], manifest=manifest, detection=review["detection"],
                                      mappings=review["mapping_config"], fixtures=spec["training"] + spec["holdout"],
                                      parser_kind="structured_v1")
            except ContractError as exc:
                raise HTTPException(422, str(exc)) from exc
            store.mark_intelligent_registered(candidate_id)
            store.record_audit(actor="local_operator", action="INTELLIGENT_PARSER_APPROVED",
                               object_type="plugin", object_id=spec["plugin_id"],
                               details={"candidate_id": candidate_id, "spec_fingerprint": body.spec_fingerprint})
            return registry.plugin_summary(spec["plugin_id"])

    @app.post("/api/v1/onboarding/analyze")
    def onboarding_analyze(body: OnboardingAnalyzeRequest) -> dict[str, object]:
        try:
            security_limits.validate_payload(body.payload)
        except SecurityError as exc:
            raise HTTPException(status_code=400 if isinstance(exc, InvalidPayloadError) else 413, detail=str(exc)) from exc
        return analyze_payload(body.payload)

    @app.post("/api/v1/onboarding/preview")
    def onboarding_preview(body: OnboardingPreviewRequest) -> dict[str, object]:
        try:
            security_limits.validate_payload(body.payload)
        except SecurityError as exc:
            raise HTTPException(status_code=400 if isinstance(exc, InvalidPayloadError) else 413, detail=str(exc)) from exc
        return preview_mapping(
            payload=body.payload,
            mappings=body.mappings,
            vendor=body.vendor,
            product=body.product,
            plugin_id=body.plugin_id,
        )

    @app.post("/api/v1/onboarding/validate-fixtures")
    def validate_onboarding_fixtures(body: OnboardingFixtureValidationRequest) -> dict[str, object]:
        try:
            security_limits.validate_batch(body.payloads)
        except SecurityError as exc:
            raise HTTPException(status_code=400 if isinstance(exc, InvalidPayloadError) else 413, detail=str(exc)) from exc
        previews = [
            preview_mapping(
                payload=payload, mappings=body.mappings, vendor=body.vendor,
                product=body.product, plugin_id=body.plugin_id
            )
            for payload in body.payloads
        ]
        ready = sum(1 for item in previews if item["validation"]["ready_for_plugin_review"])
        return {
            "plugin_id": body.plugin_id,
            "fixtures": len(previews),
            "ready": ready,
            "failed": len(previews) - ready,
            "all_ready": ready == len(previews),
            "auto_activated": False,
            "results": [item["validation"] for item in previews],
        }

    @app.post("/api/v1/onboarding/drafts")
    def save_onboarding_draft(body: OnboardingDraftRequest) -> dict[str, object]:
        try:
            security_limits.validate_payload(body.payload)
        except SecurityError as exc:
            raise HTTPException(status_code=400 if isinstance(exc, InvalidPayloadError) else 413, detail=str(exc)) from exc
        preview = preview_mapping(
            payload=body.payload,
            mappings=body.mappings,
            vendor=body.vendor,
            product=body.product,
            plugin_id=body.plugin_id,
        )
        result = store.save_onboarding_draft(
            plugin_id=body.plugin_id,
            vendor=body.vendor,
            product=body.product,
            payload=body.payload,
            analysis=preview["analysis"],
            mappings=body.mappings,
            preview=preview,
        )
        store.record_audit(
            actor="local_operator",
            action="PLUGIN_DRAFT_CREATED",
            object_type="onboarding_draft",
            object_id=result["draft_id"],
            details={
                "plugin_id": body.plugin_id,
                "ready_for_review": preview["validation"]["ready_for_plugin_review"],
                "auto_activated": False,
                "authoring_mode": "RULE_BASED_OFFLINE",
            },
        )
        return {**result, "analysis": preview["analysis"]}

    @app.get("/api/v1/onboarding/drafts")
    def onboarding_drafts(limit: int = Query(50, ge=1, le=200)) -> list[dict[str, object]]:
        return store.list_onboarding_drafts(limit)

    def missing_draft():
        return HTTPException(status_code=404, detail=(
            "Draft unavailable in this hosted runtime. Temporary state may have expired or been routed to another instance. Recreate the draft or use the offline application."
            if runtime.temporary else "draft not found"
        ))

    @app.get("/api/v1/onboarding/drafts/{draft_id}")
    def get_onboarding_draft(draft_id: str) -> dict[str, object]:
        draft = store.get_onboarding_draft(draft_id)
        if not draft:
            raise missing_draft()
        return draft

    def draft_detection(draft, submitted):
        rules = submitted if submitted is not None else draft["analysis"].get("suggested_detection", {"rules": {}})
        if "structured_signature" in rules:
            raise ContractError("structured signatures require the multi-sample review workflow")
        if not isinstance(rules.get("rules"), dict):
            raise ContractError("detection.rules must be an object")
        if set(rules["rules"]) - {"all_contains", "any_contains", "none_contains"}:
            raise ContractError("onboarding accepts literal marker rules only; regex is restricted to trusted local plugins")
        # Check structure/limits and confidence before any persistence.
        evaluate_detection_rules(rules, "", plugin_id=draft["plugin_id"])
        return rules

    @app.post("/api/v1/onboarding/drafts/{draft_id}/test")
    def test_onboarding_draft(draft_id: str, body: DraftTestRequest) -> dict[str, object]:
        draft = store.get_onboarding_draft(draft_id)
        if not draft:
            raise missing_draft()
        try:
            security_limits.validate_payload(body.payload)
        except SecurityError as exc:
            raise HTTPException(status_code=400 if isinstance(exc, InvalidPayloadError) else 413, detail=str(exc)) from exc
        try:
            rules = draft_detection(draft, body.detection_rules)
            detection = evaluate_detection_rules(rules, body.payload, plugin_id=draft["plugin_id"])
        except ContractError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        mapped, warnings = validate_configured_sample(body.payload, draft["preview"]["draft_mapping_config"])
        return {
            "detection": detection,
            "normalized_preview": mapped,
            "validation": {"ready_for_plugin_review": not warnings, "warnings": warnings},
        }

    @app.post("/api/v1/onboarding/drafts/{draft_id}/register")
    def register_onboarding_draft(draft_id: str, body: DraftRegisterRequest) -> dict[str, object]:
        with registry.lock:
            draft = store.get_onboarding_draft(draft_id)
            if not draft:
                raise missing_draft()
            if draft["status"] == "REGISTERED":
                raise HTTPException(status_code=409, detail="draft already registered")
            plugin_id = draft["plugin_id"]
            if plugin_id in registry._all_plugins:
                raise HTTPException(status_code=409, detail=f"a parser with id {plugin_id!r} already exists")
            if not draft["preview"]["validation"]["ready_for_plugin_review"]:
                raise HTTPException(status_code=400, detail="draft mapping needs correction before registration")
            mapping_config = draft["preview"]["draft_mapping_config"]
            mapping_config["mapping_version"] = "1.0.0"
            manifest = {
                "id": plugin_id, "version": "1.0.0", "vendor": draft["vendor"],
                "product": draft["product"], "format": draft["analysis"].get("format_hint", "text"),
                "enabled": True, "parser": {"file": "parser.py", "function": "parse"},
                "detection": "detection.yaml", "mappings": "mappings.yaml",
            }
            fixtures = [draft["payload"], *(body.fixtures or [])]
            fixtures = list(dict.fromkeys(fixtures))
            try:
                security_limits.validate_batch(fixtures)
            except SecurityError as exc:
                raise HTTPException(status_code=400 if isinstance(exc, InvalidPayloadError) else 413, detail=str(exc)) from exc
            try:
                detection = draft_detection(draft, body.detection_rules)
                for index, fixture in enumerate(fixtures, 1):
                    verdict = evaluate_detection_rules(detection, fixture, plugin_id=plugin_id)
                    if not verdict["matched"]:
                        raise ContractError(f"fixture {index} does not satisfy detection rules")
                    _, warnings = validate_configured_sample(fixture, mapping_config)
                    if warnings:
                        raise ContractError(f"fixture {index} does not satisfy mapping: {'; '.join(warnings)}")
                registry.write_plugin(plugin_id, manifest=manifest, detection=detection,
                                      mappings=mapping_config, fixtures=fixtures)
            except ContractError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            store.update_onboarding_draft_status(draft_id, "REGISTERED")
            store.record_audit(actor="local_operator", action="PARSER_REGISTERED", object_type="plugin",
                               object_id=plugin_id, details={"draft_id": draft_id, "source": "onboarding_draft"})
            return registry.plugin_summary(plugin_id)

    def hosted_only():
        if not runtime.temporary:
            raise HTTPException(status_code=404, detail="hosted demo endpoint is unavailable offline")

    def hosted_draft(body, draft_id=None):
        candidate = store.get_onboarding_draft(draft_id) if draft_id else None
        fields = ("plugin_id", "vendor", "product", "payload", "mappings")
        if candidate and candidate["status"] != "REGISTERED" and all(candidate[k] == getattr(body, k) for k in fields):
            return candidate["draft_id"]
        return save_onboarding_draft(body)["draft_id"]

    @app.post("/api/v1/onboarding/demo/test")
    def hosted_test(body: HostedDraftTestRequest) -> dict[str, object]:
        hosted_only()
        # Preview and validate from submitted inputs, never trust client analysis.
        try:
            security_limits.validate_payload(body.draft.payload)
            security_limits.validate_payload(body.payload)
            preview = preview_mapping(payload=body.draft.payload, mappings=body.draft.mappings,
                                      vendor=body.draft.vendor, product=body.draft.product,
                                      plugin_id=body.draft.plugin_id)
            rules = draft_detection({"analysis": preview["analysis"], "plugin_id": body.draft.plugin_id}, body.detection_rules)
            detection = evaluate_detection_rules(rules, body.payload, plugin_id=body.draft.plugin_id)
            mapped, warnings = validate_configured_sample(body.payload, preview["draft_mapping_config"])
            return {"detection": detection, "normalized_preview": mapped,
                    "validation": {"ready_for_plugin_review": not warnings, "warnings": warnings}}
        except SecurityError as exc:
            raise HTTPException(status_code=400 if isinstance(exc, InvalidPayloadError) else 413, detail=str(exc)) from exc
        except ContractError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/onboarding/demo/register-and-verify")
    def hosted_register(body: HostedRegistrationRequest) -> dict[str, object]:
        hosted_only()
        # Both registration and proof run in a single request and runtime.
        with registry.lock:
            draft_id = hosted_draft(body.draft, body.draft_id)
            plugin = register_onboarding_draft(draft_id, DraftRegisterRequest(
                detection_rules=body.detection_rules, fixtures=body.fixtures))
            result = engine.process(body.draft.payload).model_dump(mode="json")
            return {"plugin": plugin, "verification": result,
                    "verified": result["status"] == "STORED" and result.get("plugin_id") == body.draft.plugin_id,
                    "temporary": True}

    return app


app = create_app()

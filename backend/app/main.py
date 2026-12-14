"""FastAPI 8-route service and OpenAPI exporter for parsimonious-pi-grammar-gate."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.app.config import Settings, load_settings
from backend.app.engine import GrammarGateService
from backend.app.governor import evaluate_governor, verify_upstream_baseline
from backend.app.grammars import builtin_grammars
from backend.app.provenance import SEALED_MANIFEST_SHA256, source_hashes
from backend.app.schemas import (
    BenchmarkPayload,
    ErrorResponse,
    GrammarCreateRequest,
    GrammarListResponse,
    GrammarRecord,
    HealthResponse,
    ParseCompareRequest,
    ParseCompareResponse,
    RedactScanRequest,
    RedactScanResponse,
    RedactSpan,
    StreamProbeRequest,
    StreamProbeResponse,
    TelemetryResponse,
)
from backend.app.security import redact_secrets, run_admission_checks, validate_strict_rfc8259
from backend.app.store import GrammarAuditStore, compute_rules_sha256


class JsonEnvelope:
    """Reject ambiguous JSON before the framework discards duplicate keys."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] != "http"
            or scope["method"] != "POST"
            or scope["path"]
            not in {
                "/api/v1/grammars",
                "/api/v1/parse/compare",
                "/api/v1/parse/stream-probe",
                "/api/v1/redact/scan",
            }
        ):
            await self.app(scope, receive, send)
            return

        # Allow for JSON escapes, grammar text and chunk framing. Count bytes
        # as they arrive, including requests with no Content-Length.
        body = bytearray()
        limit = 4 * 1024 * 1024
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > limit:
                await JSONResponse({"detail": "Request too large"}, 400)(scope, receive, send)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        try:
            valid, _ = validate_strict_rfc8259(body.decode("utf-8"))
        except UnicodeDecodeError:
            valid = False
        if not valid:
            await JSONResponse({"detail": "Invalid JSON body"}, 400)(scope, receive, send)
            return

        consumed = False

        async def replay() -> Message:
            nonlocal consumed
            if consumed:
                return await receive()
            consumed = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct the hardened 8-route FastAPI application."""
    cfg = settings or load_settings()
    store = GrammarAuditStore(cfg.db_path)
    store.seed_builtins(builtin_grammars())
    gate_service = GrammarGateService(cfg, store)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        store.seed_builtins(builtin_grammars())
        yield

    app = FastAPI(
        title="parsimonious-pi-grammar-gate",
        version="1.0.0",
        description=(
            "Hardened CPU-local PEG grammar gate, constrained LLM tool-call & streaming "
            "prefix verifier for Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64)."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(JsonEnvelope)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[origin for origin in cfg.cors_origins if origin not in {"*", "null"}],
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

    @app.exception_handler(RequestValidationError)
    async def invalid_input(_req: Request, exc: RequestValidationError) -> JSONResponse:
        # Input, context and parser messages can carry entire credentials.
        detail = [
            {"loc": err["loc"], "type": err["type"], "msg": "Invalid request field"}
            for err in exc.errors()
        ]
        return JSONResponse(status_code=422, content={"detail": detail})

    @app.exception_handler(TimeoutError)
    async def scan_timeout(_req: Request, _exc: TimeoutError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": "Scan budget exceeded"})

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_req: Request, _exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error"},
        )

    @app.get("/health", response_model=HealthResponse, tags=["system"])
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            engine="parsimonious-pi-grammar-gate",
            upstream_version="0.11.0",
        )

    @app.get("/api/v1/system/telemetry", response_model=TelemetryResponse, tags=["system"])
    async def system_telemetry(
        simulated_temp_c: float | None = Query(default=None, ge=0.0, le=125.0),
        simulated_rss_mb: float | None = Query(default=None, ge=1.0, le=16384.0),
    ) -> TelemetryResponse:
        gov = evaluate_governor(
            cfg,
            simulated_temp_c=simulated_temp_c,
            simulated_rss_mb=simulated_rss_mb,
        )
        integrity = verify_upstream_baseline(cfg.upstream_baseline_dir)
        wal = store.wal_status()
        return TelemetryResponse(
            hardware_target="Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64)",
            ram_cap_mb=cfg.max_ram_mb,
            rss_budget_mb=cfg.rss_budget_mb,
            current_rss_mb=gov.current_rss_mb,
            temperature_c=gov.temperature_c,
            thermal_state=gov.thermal_state,
            packrat_cache_cap=gov.packrat_cache_cap,
            sqlite_wal_status=wal,
            upstream_baseline_verified=integrity.verified,
            upstream_commit_sha=integrity.upstream_commit_sha,
        )

    @app.get("/api/v1/grammars", response_model=GrammarListResponse, tags=["grammars"])
    async def list_grammars() -> GrammarListResponse:
        return GrammarListResponse(grammars=store.list_grammars())

    @app.post(
        "/api/v1/grammars",
        response_model=GrammarRecord,
        status_code=status.HTTP_201_CREATED,
        tags=["grammars"],
        responses={400: {"model": ErrorResponse}},
    )
    async def create_grammar(body: GrammarCreateRequest) -> GrammarRecord:
        if min(len(body.title.strip()), len(body.description.strip())) < 2:
            raise HTTPException(status_code=400, detail="Invalid grammar metadata")
        existing = store.get_grammar(body.name)
        if existing is not None and existing.category == "builtin":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot overwrite builtin grammar",
            )
        try:
            compiled = gate_service.compile_cached(body.rules_text)
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail=[{"loc": ["body", "rules_text"], "type": "value_error", "msg": str(exc)}],
            ) from exc

        default_rule_name = str(getattr(compiled.default_rule, "name", "") or "root")
        record = GrammarRecord(
            name=body.name,
            title=body.title.strip(),
            category="custom",
            description=body.description.strip(),
            rules_text=body.rules_text,
            default_rule=default_rule_name,
            rule_count=len(compiled),
            sha256=compute_rules_sha256(body.rules_text),
        )
        return store.upsert_custom_grammar(record)

    @app.post(
        "/api/v1/parse/compare",
        response_model=ParseCompareResponse,
        tags=["parse"],
        responses={
            400: {"model": ErrorResponse},
            404: {"model": ErrorResponse},
            503: {"model": ErrorResponse},
        },
    )
    async def parse_compare(body: ParseCompareRequest) -> ParseCompareResponse:
        try:
            response, is_shed = gate_service.compare(
                grammar_name=body.grammar_name,
                custom_rules=body.custom_rules,
                payload=body.payload,
                run_baseline=body.run_baseline,
                strict_rfc8259=body.strict_rfc8259,
                redact_secrets_flag=body.redact_secrets,
                max_depth=body.max_depth if "max_depth" in body.model_fields_set else cfg.max_depth,
                max_steps=body.max_steps if "max_steps" in body.model_fields_set else cfg.max_steps,
                max_nodes=body.max_nodes if "max_nodes" in body.model_fields_set else cfg.max_nodes,
                regex_timeout_s=body.regex_timeout_s
                if "regex_timeout_s" in body.model_fields_set
                else cfg.regex_timeout_s,
                simulated_temp_c=body.simulated_temp_c,
                simulated_rss_mb=body.simulated_rss_mb,
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Unknown grammar"
            ) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail=[
                    {
                        "loc": ["body", "custom_rules"],
                        "type": "value_error",
                        "msg": "Invalid or unsafe PEG grammar",
                    }
                ],
            ) from exc

        if is_shed and body.enforce_http_503:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=response.hardened.error_message or "Thermal or memory cap shed",
            )
        return response

    @app.post(
        "/api/v1/parse/stream-probe",
        response_model=StreamProbeResponse,
        tags=["parse"],
        responses={400: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
    )
    async def parse_stream_probe(body: StreamProbeRequest) -> StreamProbeResponse:
        try:
            return gate_service.stream_probe(
                grammar_name=body.grammar_name,
                custom_rules=body.custom_rules,
                chunks=body.chunks,
                redact_secrets_flag=body.redact_secrets,
                max_depth=body.max_depth if "max_depth" in body.model_fields_set else cfg.max_depth,
                max_steps=body.max_steps if "max_steps" in body.model_fields_set else cfg.max_steps,
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Unknown grammar"
            ) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail=[
                    {
                        "loc": ["body", "custom_rules"],
                        "type": "value_error",
                        "msg": "Invalid or unsafe PEG grammar",
                    }
                ],
            ) from exc

    @app.post(
        "/api/v1/redact/scan",
        response_model=RedactScanResponse,
        tags=["security"],
        responses={400: {"model": ErrorResponse}},
    )
    async def redact_scan(body: RedactScanRequest) -> RedactScanResponse:
        red = redact_secrets(body.text)
        adm = run_admission_checks(
            body.text,
            check_rfc8259=body.check_rfc8259,
            max_input_bytes=cfg.max_input_bytes,
            max_depth=cfg.max_depth,
        )
        return RedactScanResponse(
            redacted_text=red.redacted_text,
            redacted_count=red.redacted_count,
            matched_classes=red.matched_classes,
            spans=[RedactSpan(rule=h.rule, start=h.start, end=h.end) for h in red.spans],
            anti_pickle_passed=adm.anti_pickle_passed,
            rfc8259_passed=adm.rfc8259_passed,
            admission_reasons=adm.reasons,
            scan_duration_ms=red.duration_ms,
        )

    @app.get(
        "/api/v1/benchmarks/latest",
        response_model=BenchmarkPayload,
        tags=["benchmarks"],
        responses={404: {"model": ErrorResponse}, 503: {"model": ErrorResponse}},
    )
    async def latest_benchmarks() -> BenchmarkPayload:
        if not cfg.metrics_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Sealed benchmark report not generated yet",
            )
        try:
            raw: BenchmarkPayload = json.loads(cfg.metrics_path.read_text(encoding="utf-8"))
            provenance = raw["provenance"]
            integrity = verify_upstream_baseline(cfg.upstream_baseline_dir)
            gates = raw["ci_gates"]
            passed = sum(g["passed"] is True for g in gates)
            if (
                not integrity.verified
                or provenance["upstream_commit_sha"] != integrity.upstream_commit_sha
                or provenance["sealed_manifest_sha256"] != SEALED_MANIFEST_SHA256
                or provenance["evaluated_source_hashes"] != source_hashes(cfg.repo_root)
                or raw["gates_total"] != 10
                or len(gates) != 10
                or len({gate["id"] for gate in gates}) != 10
                or raw["gates_passed"] != passed
                or raw["overall_pass"] is not (passed == 10)
            ):
                raise ValueError("Metrics drift")
            return raw
        except (ValueError, TypeError, KeyError, OSError, RecursionError) as exc:
            raise HTTPException(status_code=503, detail="Unverified benchmark report") from exc

    return app


app = create_app()


def export_openapi(output_path: Path | None = None) -> Path:
    """Export canonical LF byte-identical OpenAPI schema to backend/docs/openapi.json."""
    target = output_path or (Path(__file__).resolve().parents[1] / "docs" / "openapi.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    schema = app.openapi()
    serialized = json.dumps(schema, indent=2, sort_keys=True) + "\n"
    target.write_bytes(serialized.encode("utf-8"))
    return target


if __name__ == "__main__":
    exported = export_openapi()
    print(f"Exported OpenAPI schema to {exported}")

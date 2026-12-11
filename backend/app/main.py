import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest
from sqlalchemy import text

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.logging import configure_logging, correlation_id_ctx
from app.core.rate_limit import SecurityAndCorrelationMiddleware
from app.db.base import Base
from app.db.seed import seed_database
from app.db.session import SessionLocal, engine
from app.services.realtime import ws_hub

configure_logging()
logger = logging.getLogger(__name__)

REQUEST_COUNTER = Counter("threatlens_http_requests_total", "Total HTTP requests", ["method", "path"])


@asynccontextmanager
async def lifespan(app: FastAPI):
    ws_hub.set_loop(asyncio.get_running_loop())
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
        logger.info("ThreatLens database initialized and seeded")
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="ThreatLens CTI Platform API",
        version="1.0.0",
        description="Enterprise Cyber Threat Intelligence aggregation, correlation, scoring, and SOC operations API.",
        openapi_url=f"{settings.api_v1_prefix}/openapi.json",
        docs_url=f"{settings.api_v1_prefix}/docs",
        lifespan=lifespan,
    )

    app.add_middleware(SecurityAndCorrelationMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        code_map = {
            401: "UNAUTHORIZED",
            403: "FORBIDDEN",
            404: "NOT_FOUND",
            409: "CONFLICT",
            422: "VALIDATION_ERROR",
            429: "RATE_LIMIT_EXCEEDED",
        }
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error_code": code_map.get(exc.status_code, f"HTTP_{exc.status_code}"),
                "message": str(exc.detail),
                "correlation_id": correlation_id_ctx.get("-"),
            },
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error_code": "VALIDATION_ERROR",
                "message": "Request schema validation failed",
                "correlation_id": correlation_id_ctx.get("-"),
            },
        )

    @app.get("/health", tags=["Observability"])
    def health() -> dict:
        return {"status": "ok", "service": "threatlens-api"}

    @app.get("/ready", tags=["Observability"])
    def readiness() -> JSONResponse:
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
            return JSONResponse({"status": "ready", "database": "connected"})
        except Exception as exc:
            return JSONResponse(
                status_code=503,
                content={"status": "not_ready", "error": str(exc)},
            )
        finally:
            db.close()

    @app.get("/metrics", tags=["Observability"])
    def metrics() -> Response:
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    app.include_router(api_router, prefix=settings.api_v1_prefix)
    return app


app = create_app()

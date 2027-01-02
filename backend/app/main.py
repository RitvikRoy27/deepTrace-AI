from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes.dpi import router as dpi_router
from app.api.routes.health import router as health_router
from app.api.routes.monitor import router as monitor_router
from app.api.routes.threats import router as threats_router
from app.core.config import settings
from app.services.monitor_service import monitor_manager


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Ensure active capture subprocesses are stopped cleanly on shutdown."""
    try:
        yield
    finally:
        monitor_manager.stop()


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    app = FastAPI(
        title=settings.app_name,
        version=settings.version,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(health_router, prefix=settings.api_prefix)
    app.include_router(monitor_router, prefix=settings.api_prefix)
    app.include_router(dpi_router, prefix=settings.api_prefix)
    app.include_router(threats_router, prefix=settings.api_prefix)
    return app


app = create_app()

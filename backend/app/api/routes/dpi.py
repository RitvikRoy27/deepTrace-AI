from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Query

from app.services.dpi_aggregator import (
    VALID_DOMAIN_SOURCES,
    VALID_FLOW_STATES,
    VALID_INSPECTION_SOURCES,
    VALID_PROTOCOL_KINDS,
)
from app.services.monitor_service import monitor_manager

router = APIRouter(prefix="/dpi", tags=["dpi-inspection"])


@router.get("/summary")
def get_dpi_summary(
    top_n: int = Query(default=20, ge=1, le=100),
) -> Dict[str, Any]:
    """Return aggregated DPI telemetry derived from the single active monitor stream."""
    return monitor_manager.get_dpi_summary(top_n=top_n)


@router.get("/flows")
def get_dpi_flows(
    limit: int = Query(default=100, ge=1, le=500),
    app: Optional[str] = Query(default=None, max_length=64),
    protocol: Optional[str] = Query(default=None, max_length=32),
    ip_version: Optional[int] = Query(default=None),
    inspection_source: Optional[str] = Query(default=None, max_length=32),
    state: Optional[str] = Query(default=None, max_length=32),
    search: Optional[str] = Query(default=None, max_length=128),
) -> Dict[str, Any]:
    """Return active and recently observed bidirectional TCP/UDP flows from bounded state."""
    if ip_version is not None and ip_version not in (4, 6):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid ip_version '{ip_version}'. Allowed values: 4, 6.",
        )

    if inspection_source is not None and inspection_source.strip():
        normalized_source = inspection_source.strip().upper()
        if normalized_source not in VALID_INSPECTION_SOURCES:
            allowed = ", ".join(sorted(VALID_INSPECTION_SOURCES))
            raise HTTPException(
                status_code=400,
                detail=f"Invalid inspection_source '{inspection_source}'. Allowed values: {allowed}.",
            )

    if state is not None and state.strip():
        normalized_state = state.strip().lower()
        if normalized_state not in VALID_FLOW_STATES:
            allowed = ", ".join(sorted(VALID_FLOW_STATES))
            raise HTTPException(
                status_code=400,
                detail=f"Invalid flow state '{state}'. Allowed values: {allowed}.",
            )

    return monitor_manager.get_dpi_flows(
        limit=limit,
        app=app,
        protocol=protocol,
        ip_version=ip_version,
        inspection_source=inspection_source,
        state=state,
        search=search,
    )


@router.get("/domains")
def get_dpi_domains(
    limit: int = Query(default=50, ge=1, le=300),
    source: Optional[str] = Query(default=None, max_length=16),
    app: Optional[str] = Query(default=None, max_length=64),
    search: Optional[str] = Query(default=None, max_length=128),
) -> Dict[str, Any]:
    """Return top domains, DNS query/response history, and TLS SNI / HTTP Host records."""
    if source is not None and source.strip():
        normalized_source = source.strip().lower()
        if normalized_source not in VALID_DOMAIN_SOURCES:
            allowed = ", ".join(sorted(VALID_DOMAIN_SOURCES))
            raise HTTPException(
                status_code=400,
                detail=f"Invalid domain source '{source}'. Allowed values: {allowed}.",
            )

    return monitor_manager.get_dpi_domains(
        limit=limit,
        source=source,
        app=app,
        search=search,
    )


@router.get("/protocols")
def get_dpi_protocols(
    limit: int = Query(default=50, ge=1, le=200),
    kind: Optional[str] = Query(default=None, max_length=24),
    search: Optional[str] = Query(default=None, max_length=128),
) -> Dict[str, Any]:
    """Return unified protocol stats and bounded ICMP, ARP, and unsupported records."""
    if kind is not None and kind.strip():
        normalized_kind = kind.strip().lower()
        if normalized_kind not in VALID_PROTOCOL_KINDS:
            allowed = ", ".join(sorted(VALID_PROTOCOL_KINDS))
            raise HTTPException(
                status_code=400,
                detail=f"Invalid protocol kind '{kind}'. Allowed values: {allowed}.",
            )

    return monitor_manager.get_dpi_protocols(
        limit=limit,
        kind=kind,
        search=search,
    )

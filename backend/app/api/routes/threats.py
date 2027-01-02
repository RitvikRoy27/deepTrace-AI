import json
from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Path, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.services.monitor_service import monitor_manager
from app.services.threat_detector import (
    VALID_THREAT_CATEGORIES,
    VALID_THREAT_SEVERITIES,
    VALID_THREAT_STATUSES,
)

router = APIRouter(prefix="/threats", tags=["threat-detection"])


class DispositionUpdateRequest(BaseModel):
    disposition: str = Field(..., min_length=1, max_length=64)


class AnalystNoteRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=1200)


@router.get("/summary")
def get_threat_summary() -> Dict[str, Any]:
    """Return passive threat detection summary from the single live monitor stream."""
    return monitor_manager.get_threat_summary()


@router.get("/alerts")
def get_threat_alerts(
    limit: int = Query(default=100, ge=1, le=200),
    status: Optional[str] = Query(default=None, max_length=24),
    severity: Optional[str] = Query(default=None, max_length=24),
    category: Optional[str] = Query(default=None, max_length=48),
    search: Optional[str] = Query(default=None, max_length=128),
) -> Dict[str, Any]:
    """Return filtered, deduplicated heuristic threat alerts."""
    if status is not None and status.strip():
        norm_status = status.strip().lower()
        if norm_status not in VALID_THREAT_STATUSES:
            allowed = ", ".join(sorted(VALID_THREAT_STATUSES))
            raise HTTPException(
                status_code=400,
                detail=f"Invalid alert status '{status}'. Allowed values: {allowed}.",
            )

    if severity is not None and severity.strip():
        norm_sev = severity.strip().upper()
        if norm_sev != "ALL" and norm_sev not in VALID_THREAT_SEVERITIES:
            allowed = ", ".join(["ALL", *sorted(VALID_THREAT_SEVERITIES)])
            raise HTTPException(
                status_code=400,
                detail=f"Invalid severity '{severity}'. Allowed values: {allowed}.",
            )

    if category is not None and category.strip():
        norm_cat = category.strip().upper()
        if norm_cat != "ALL" and norm_cat not in VALID_THREAT_CATEGORIES:
            allowed = ", ".join(["ALL", *sorted(VALID_THREAT_CATEGORIES)])
            raise HTTPException(
                status_code=400,
                detail=f"Invalid threat category '{category}'. Allowed values: {allowed}.",
            )

    return monitor_manager.get_threat_alerts(
        limit=limit,
        status=status,
        severity=severity,
        category=category,
        search=search,
    )


@router.get("/rules")
def get_threat_rules() -> Dict[str, Any]:
    """Return passive detection rules, thresholds, windows, and known limitations."""
    return monitor_manager.get_threat_rules()


def _require_alert_result(result: Optional[Any], alert_id: str) -> Any:
    if result is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert '{alert_id}' was not found in retained memory (it may have expired or been evicted).",
        )
    return result


@router.get("/alerts/{alert_id}/investigation")
def get_threat_alert_investigation(
    alert_id: str = Path(..., min_length=3, max_length=32),
) -> Dict[str, Any]:
    """Return full investigation details, correlation, timeline, and workspace state."""
    result = monitor_manager.get_threat_alert_investigation(alert_id)
    return _require_alert_result(result, alert_id)


@router.get("/alerts/{alert_id}/flows")
def get_threat_alert_flows(
    alert_id: str = Path(..., min_length=3, max_length=32),
    limit: int = Query(default=100, ge=1, le=150),
) -> Dict[str, Any]:
    """Return correlated TCP/UDP flows and protocol records for the selected alert."""
    result = monitor_manager.get_threat_alert_flows(alert_id, limit=limit)
    return _require_alert_result(result, alert_id)


@router.get("/alerts/{alert_id}/timeline")
def get_threat_alert_timeline(
    alert_id: str = Path(..., min_length=3, max_length=32),
    limit: int = Query(default=200, ge=1, le=250),
) -> Dict[str, Any]:
    """Return chronological activity timeline built strictly from available telemetry."""
    result = monitor_manager.get_threat_alert_timeline(alert_id, limit=limit)
    return _require_alert_result(result, alert_id)


@router.put("/alerts/{alert_id}/disposition")
def update_threat_alert_disposition(
    payload: DispositionUpdateRequest,
    alert_id: str = Path(..., min_length=3, max_length=32),
) -> Dict[str, Any]:
    """Record a manual analyst disposition without changing detector severity."""
    try:
        result = monitor_manager.set_threat_alert_disposition(
            alert_id, payload.disposition
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _require_alert_result(result, alert_id)


@router.post("/alerts/{alert_id}/notes")
def add_threat_alert_note(
    payload: AnalystNoteRequest,
    alert_id: str = Path(..., min_length=3, max_length=32),
) -> Dict[str, Any]:
    """Append a bounded analyst investigation note for the selected alert."""
    try:
        result = monitor_manager.add_threat_alert_note(alert_id, payload.text)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _require_alert_result(result, alert_id)


@router.get("/alerts/{alert_id}/export")
def export_threat_alert(
    alert_id: str = Path(..., min_length=3, max_length=32),
    format: str = Query(default="json", max_length=16),
) -> Response:
    """Export bounded heuristic investigation evidence in JSON or CSV format."""
    try:
        result = monitor_manager.export_threat_alert(alert_id, format)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    media_type, filename, body = _require_alert_result(result, alert_id)
    content = (
        json.dumps(body, indent=2)
        if media_type == "application/json"
        else str(body)
    )
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )

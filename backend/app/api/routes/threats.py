from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Query

from app.services.monitor_service import monitor_manager
from app.services.threat_detector import (
    VALID_THREAT_CATEGORIES,
    VALID_THREAT_SEVERITIES,
    VALID_THREAT_STATUSES,
)

router = APIRouter(prefix="/threats", tags=["threat-detection"])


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

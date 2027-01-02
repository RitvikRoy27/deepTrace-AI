import asyncio
import json
from typing import Any, AsyncGenerator, Dict, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from app.services.monitor_service import (
    CaptureAlreadyRunningError,
    InvalidInterfaceError,
    monitor_manager,
)

router = APIRouter(prefix="/monitor", tags=["live-monitor"])


class StartMonitorRequest(BaseModel):
    interface: str = Field(..., min_length=1, max_length=256)


@router.get("/interfaces")
def get_interfaces() -> Dict[str, Any]:
    """List available Windows Npcap capture interfaces via dumpcap.exe."""
    try:
        interfaces = monitor_manager.list_interfaces()
        return {"interfaces": interfaces}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.post("/start")
def start_monitor(payload: StartMonitorRequest) -> Dict[str, Any]:
    """Start real-time Windows dumpcap -> WSL2 C++ DPI engine capture."""
    try:
        status = monitor_manager.start(payload.interface)
        return {"status": status}
    except CaptureAlreadyRunningError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except InvalidInterfaceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.post("/stop")
def stop_monitor() -> Dict[str, Any]:
    """Gracefully stop active capture and drain the DPI pipeline."""
    status = monitor_manager.stop()
    return {
        "status": status,
        "stats": monitor_manager.get_stats(),
    }


@router.get("/status")
def get_monitor_status() -> Dict[str, Any]:
    """Return separate capture and DPI processing status."""
    return monitor_manager.get_status()


@router.get("/stats")
def get_monitor_stats() -> Dict[str, Any]:
    """Return aggregate live traffic statistics."""
    return monitor_manager.get_stats()


@router.get("/packets")
def get_monitor_packets(
    limit: int = Query(default=100, ge=1, le=500),
    protocol: Optional[str] = Query(default=None),
    ip_version: Optional[int] = Query(default=None),
    search: Optional[str] = Query(default=None),
) -> Dict[str, Any]:
    """Return recent packet metadata from the bounded ring buffer."""
    if ip_version is not None and ip_version not in (4, 6):
        raise HTTPException(
            status_code=400,
            detail="Invalid ip_version. Allowed values: 4, 6.",
        )
    packets = monitor_manager.get_packets(
        limit=limit,
        protocol=protocol,
        ip_version=ip_version,
        search=search,
    )
    return {
        "count": len(packets),
        "packets": packets,
    }


@router.get("/stream")
async def stream_monitor_events(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    protocol: Optional[str] = Query(default=None),
    ip_version: Optional[int] = Query(default=None),
    search: Optional[str] = Query(default=None),
) -> StreamingResponse:
    """Stream live monitor snapshots over Server-Sent Events (SSE)."""
    if ip_version is not None and ip_version not in (4, 6):
        raise HTTPException(
            status_code=400,
            detail="Invalid ip_version. Allowed values: 4, 6.",
        )

    async def event_generator() -> AsyncGenerator[str, None]:
        last_seq = -1
        ticks = 0
        while True:
            if await request.is_disconnected():
                break

            current_seq = monitor_manager.get_seq()
            if current_seq != last_seq or ticks >= 5:
                snapshot = monitor_manager.get_snapshot(
                    limit=limit,
                    protocol=protocol,
                    ip_version=ip_version,
                    search=search,
                )
                last_seq = snapshot["status"]["seq"]
                ticks = 0
                yield f"event: snapshot\ndata: {json.dumps(snapshot)}\n\n"
            else:
                ticks += 1

            await asyncio.sleep(0.35)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )

"""
FastAPI server for the LAN Scanner Dashboard.
Provides REST API endpoints for network scanning and device information.
"""

import asyncio
import json
import time
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import uvicorn

from scanner import scan_network

app = FastAPI(title="LAN Scanner Dashboard API")

# Enable CORS for local development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory cache
_scan_cache = {
    "devices": [],
    "last_scan": None,
    "scanning": False,
    "scan_duration": 0,
    "subnet": "",
}


@app.get("/api/devices")
async def get_devices():
    """Return the cached scan results."""
    return JSONResponse(content={
        "devices": _scan_cache["devices"],
        "last_scan": _scan_cache["last_scan"],
        "scanning": _scan_cache["scanning"],
        "scan_duration": _scan_cache["scan_duration"],
        "device_count": len(_scan_cache["devices"]),
        "summary": _generate_summary(_scan_cache["devices"]),
    })


@app.get("/api/scan")
async def trigger_scan():
    """Trigger a new network scan."""
    if _scan_cache["scanning"]:
        return JSONResponse(
            content={"status": "already_scanning", "message": "A scan is already in progress."},
            status_code=409,
        )

    _scan_cache["scanning"] = True
    start_time = time.time()

    try:
        devices = await scan_network()
        elapsed = round(time.time() - start_time, 1)

        _scan_cache["devices"] = devices
        _scan_cache["last_scan"] = time.time()
        _scan_cache["scan_duration"] = elapsed
        _scan_cache["scanning"] = False

        return JSONResponse(content={
            "status": "complete",
            "devices": devices,
            "device_count": len(devices),
            "scan_duration": elapsed,
            "summary": _generate_summary(devices),
        })
    except Exception as e:
        _scan_cache["scanning"] = False
        return JSONResponse(
            content={"status": "error", "message": str(e)},
            status_code=500,
        )


@app.get("/api/device/{ip}")
async def get_device(ip: str):
    """Get detailed info for a specific device."""
    for device in _scan_cache["devices"]:
        if device["ip"] == ip:
            return JSONResponse(content=device)
    return JSONResponse(
        content={"error": "Device not found"},
        status_code=404,
    )


@app.get("/api/status")
async def get_status():
    """Get the current scan status."""
    return JSONResponse(content={
        "scanning": _scan_cache["scanning"],
        "last_scan": _scan_cache["last_scan"],
        "device_count": len(_scan_cache["devices"]),
    })


def _generate_summary(devices: list) -> dict:
    """Generate summary statistics from device list."""
    if not devices:
        return {
            "total": 0,
            "by_type": {},
            "by_risk": {"critical": 0, "high": 0, "medium": 0, "low": 0, "safe": 0},
            "total_findings": 0,
            "avg_risk_score": 0,
        }

    by_type = {}
    by_risk = {"critical": 0, "high": 0, "medium": 0, "low": 0, "safe": 0}
    total_findings = 0
    total_risk = 0

    for d in devices:
        dtype = d.get("device_type", "unknown")
        by_type[dtype] = by_type.get(dtype, 0) + 1

        risk = d.get("risk_score", 0)
        total_risk += risk
        if risk >= 60:
            by_risk["critical"] += 1
        elif risk >= 40:
            by_risk["high"] += 1
        elif risk >= 20:
            by_risk["medium"] += 1
        elif risk > 0:
            by_risk["low"] += 1
        else:
            by_risk["safe"] += 1

        total_findings += len(d.get("security_findings", []))

    return {
        "total": len(devices),
        "by_type": by_type,
        "by_risk": by_risk,
        "total_findings": total_findings,
        "avg_risk_score": round(total_risk / len(devices), 1) if devices else 0,
    }


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8099)

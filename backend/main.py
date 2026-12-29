"""NetWatch FastAPI backend.

Exposes packet capture data through a REST API for the frontend dashboard.
"""

import os
import live
from contextlib import asynccontextmanager
from fastapi import FastAPI, Query, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from analyzers.packet_analyzer import analyze_packets, MAX_PACKET_LIMIT, DEFAULT_PACKET_LIMIT
from analyzers.traffic_analyzer import (
    get_dashboard_metrics,
    get_traffic_data,
    get_protocol_distribution,
    get_devices,
    get_connections,
    get_security_events,
)

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
PCAP_PATH = os.path.join(BACKEND_DIR, "captures", "sample.pcapng")

@asynccontextmanager
async def lifespan(app):
    try:
        yield
    finally:
        live.shutdown()


app = FastAPI(lifespan=lifespan, title="NetWatch API", version="1.0.0")

app.include_router(live.router)

# Configure CORS for local Vite development origins.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    allow_private_network=True,
)


@app.get("/api/health")
async def health():
    """Health check endpoint."""
    return {"status": "ok"}


@app.get("/api/packets")
async def get_packets(
    limit: int = Query(default=DEFAULT_PACKET_LIMIT, ge=1, le=MAX_PACKET_LIMIT)
):
    """Return packets from the sample capture file."""
    # Check if the capture file exists before attempting to read it.
    if live.snapshot is None and not os.path.exists(PCAP_PATH):
        raise HTTPException(status_code=404, detail="Capture file not found")

    current = live.snapshot
    if current is not None:
        return current["packets"][-limit:]
    packets = analyze_packets(PCAP_PATH, limit=limit)
    if packets is None:
        raise HTTPException(status_code=500, detail="Failed to read capture file")
    return packets


@app.get("/api/dashboard/metrics")
async def get_dashboard_metrics_endpoint():
    """Return dashboard metrics from the capture analysis."""
    if live.snapshot is None and not os.path.exists(PCAP_PATH):
        raise HTTPException(status_code=404, detail="Capture file not found")

    current = live.snapshot
    if current is not None:
        return current["dashboard_metrics"]
    metrics = get_dashboard_metrics(PCAP_PATH)
    if metrics is None:
        raise HTTPException(status_code=500, detail="Failed to analyze capture file")
    return metrics


@app.get("/api/traffic")
async def get_traffic_endpoint():
    """Return traffic time series data from the capture."""
    if live.snapshot is None and not os.path.exists(PCAP_PATH):
        raise HTTPException(status_code=404, detail="Capture file not found")

    current = live.snapshot
    if current is not None:
        return current["traffic_data"]
    traffic = get_traffic_data(PCAP_PATH)
    if traffic is None:
        raise HTTPException(status_code=500, detail="Failed to analyze capture file")
    return traffic


@app.get("/api/protocols")
async def get_protocols_endpoint():
    """Return protocol distribution from the capture."""
    if live.snapshot is None and not os.path.exists(PCAP_PATH):
        raise HTTPException(status_code=404, detail="Capture file not found")

    current = live.snapshot
    if current is not None:
        return current["protocol_data"]
    protocols = get_protocol_distribution(PCAP_PATH)
    if protocols is None:
        raise HTTPException(status_code=500, detail="Failed to analyze capture file")
    return protocols


@app.get("/api/devices")
async def get_devices_endpoint():
    """Return device inventory from the capture analysis."""
    if live.snapshot is None and not os.path.exists(PCAP_PATH):
        raise HTTPException(status_code=404, detail="Capture file not found")

    current = live.snapshot
    if current is not None:
        return current["devices"]
    devices = get_devices(PCAP_PATH)
    if devices is None:
        raise HTTPException(status_code=500, detail="Failed to analyze capture file")
    return devices


@app.get("/api/connections")
async def get_connections_endpoint():
    """Return connection flows from the capture analysis."""
    if live.snapshot is None and not os.path.exists(PCAP_PATH):
        raise HTTPException(status_code=404, detail="Capture file not found")

    current = live.snapshot
    if current is not None:
        return current["connections"]
    connections = get_connections(PCAP_PATH)
    if connections is None:
        raise HTTPException(status_code=500, detail="Failed to analyze capture file")
    return connections


@app.get("/api/security-events")
async def get_security_events_endpoint():
    """Return security events detected in the capture analysis."""
    if live.snapshot is None and not os.path.exists(PCAP_PATH):
        raise HTTPException(status_code=404, detail="Capture file not found")

    current = live.snapshot
    if current is not None:
        return current["security_events"]
    events = get_security_events(PCAP_PATH)
    if events is None:
        raise HTTPException(status_code=500, detail="Failed to analyze capture file")
    return events

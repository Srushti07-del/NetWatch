"""Single-process local capture and session summaries."""
import json
import sqlite3
from collections import deque
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from scapy.all import conf, sniff, wrpcapng

from analyzers.shared_capture import get_parsed_capture
from analyzers.packet_analyzer import _packet_record_to_dict
from analyzers.traffic_analyzer import _build_analysis_from_parsed_capture

router = APIRouter(prefix="/api")
DB = Path(__file__).with_name("history.sqlite3")
lock = Lock()
stop = Event()
worker = None
snapshot = None
failure = None


class Options(BaseModel):
    interface: str
    filter: str = Field(default="", max_length=256)
    ports: int = Field(default=5, ge=2, le=65535)
    size: int = Field(default=1500, ge=64, le=65535)


def interfaces():
    return [str(item.network_name) for item in conf.ifaces.values()]


def publish(path, session, options):
    global snapshot
    capture = get_parsed_capture(str(path))
    if capture is None:
        raise ValueError("Cannot parse capture window")
    if not capture.packets:
        return
    data = _build_analysis_from_parsed_capture(capture, options.ports, options.size)
    report = {key: data[key] for key in (
        "start_time", "end_time", "total_packets", "total_bytes", "devices",
        "connections", "security_events", "traffic_data", "protocol_data")}
    report["session"] = session
    report["interface"] = options.interface
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS history (session TEXT PRIMARY KEY, report TEXT)")
        db.execute("INSERT OR REPLACE INTO history VALUES (?, ?)", (session, json.dumps(report)))
    data["packets"] = [_packet_record_to_dict(p) for p in capture.packets[-500:]]
    snapshot = data


def capture_loop(options):
    global failure
    packets = deque(maxlen=2000)
    session = uuid4().hex
    try:
        with TemporaryDirectory() as folder:
            path = Path(folder) / "window.pcapng"
            while not stop.is_set():
                batch = sniff(iface=options.interface, filter=options.filter or None,
                              timeout=2, count=2000 - len(packets))
                if batch:
                    packets.extend(batch)
                    wrpcapng(str(path), list(packets))
                    publish(path, session, options)
                if len(packets) == 2000:
                    packets.clear()
                    session = uuid4().hex
    except Exception as exc:
        failure = str(exc) or type(exc).__name__


@router.get("/capture")
def status():
    return dict(running=bool(worker and worker.is_alive()), error=failure,
                interfaces=interfaces(), alerts=len(snapshot["security_events"]) if snapshot else 0,
                source="Capture" if snapshot else "Sample")


def check_control(request: Request):
    if request.headers.get("x-netwatch") != "control" or request.url.hostname not in ("localhost", "127.0.0.1"):
        raise HTTPException(403, "Local controls only")
    origin = request.headers.get("origin")
    if origin and origin not in {f"http://{host}:{port}" for host in ("localhost", "127.0.0.1")
                                 for port in (5173, 3000, 8000)}:
        raise HTTPException(403, "Unknown origin")


@router.post("/capture/start")
def start(options: Options, request: Request):
    global worker, failure, snapshot
    check_control(request)
    with lock:
        if worker and worker.is_alive():
            raise HTTPException(409, "Capture already running")
        if options.interface not in interfaces():
            raise HTTPException(400, "Choose an available interface")
        stop.clear()
        failure = None
        snapshot = {"packets": [], "devices": [], "connections": [], "security_events": [],
                    "traffic_data": [], "protocol_data": [], "dashboard_metrics": {
                        "totalPackets": 0, "totalPacketsDelta": None, "bandwidthUsage": 0,
                        "bandwidthPeak": 0, "activeDevices": None, "totalDevices": 0,
                        "securityAlerts": 0, "criticalAlerts": 0}}
        worker = Thread(target=capture_loop, args=(options,), daemon=True)
        worker.start()
    return status()


def shutdown():
    with lock:
        stop.set()
        if worker:
            worker.join()


@router.post("/capture/stop")
def finish(request: Request):
    check_control(request)
    shutdown()
    return status()


@router.get("/history")
def history():
    if not DB.exists():
        return []
    with closing(sqlite3.connect(DB)) as db:
        rows = db.execute("SELECT report FROM history ORDER BY rowid DESC LIMIT 200")
        return [json.loads(row[0]) for row in rows]

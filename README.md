# NetWatch

Network Security Monitoring and Traffic Analysis Platform.

## Project Overview

NetWatch is being developed to monitor network traffic, inspect packets, identify devices, analyze connections, and detect suspicious network activity. The goal is to provide visibility into what is happening on a network, who is connected, and what those connections are doing.

## Running locally on Windows

Install Node.js, Python and Npcap with Scapy support. From the NetWatch directory run in PowerShell:

    npm.cmd ci
    python -m venv backend/.venv
    backend/.venv/Scripts/python.exe -m pip install -r backend/requirements.txt
    npm.cmd run dev:backend

In a second terminal set VITE_DEMO_MODE=false and VITE_API_BASE_URL=http://127.0.0.1:8000 in .env, then run npm.cmd run dev. Open http://localhost:5173. Use one backend worker bound to loopback. Demo mode uses fixtures.

## Monitoring

Before capture the API reads backend/captures/sample.pcapng. In Settings select an adapter, optionally enter a BPF expression, set thresholds and start capture. Use an adapter you have permission to monitor. Npcap installation settings may require administrator access. Stop capture in Settings. Closing a tab leaves the backend running. Stopping retains the latest window until another start or backend restart.

Scapy collects batches for up to two seconds and pauses during analysis. High traffic can cause gaps. The parser handles IPv4 and ARP. Each 2,000-packet window starts fresh scan detection and flow aggregation. TCP SYN scans and UDP probes use distinct destination ports. Oversized frames produce one advisory per window. Offloading can affect observed lengths. Visible pages refresh every five seconds.

Analytics shows up to 200 recent windows with UTC date filters, byte trends, record details and JSON download. SQLite stores summaries including network addresses in backend/history.sqlite3 until removed. Stop the backend before deleting this file to clear history. Raw working captures use a temporary directory. Notification preferences control the header count. Compact density reduces table spacing.

## Checks

    npm.cmd run build
    node --experimental-strip-types --test src/hooks/useApi.test.mjs
    cd backend
    .venv/Scripts/python.exe test_integration.py
    .venv/Scripts/python.exe test_packet_cache.py
    .venv/Scripts/python.exe test_inflight.py

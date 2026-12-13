import os
import time
import threading
import asyncio
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from app.sniffer import NetworkIDS

app = FastAPI(title="NetGuard IDS API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

connected_clients: list[WebSocket] = []
alert_history: list[dict] = []
main_loop = None

async def broadcast_alert(alert: dict):
    alert_history.insert(0, alert)
    for ws in list(connected_clients):
        try:
            await ws.send_json({"event": "ALERT", "data": alert})
        except Exception:
            if ws in connected_clients:
                connected_clients.remove(ws)

def handle_sniffer_alert(alert: dict):
    if main_loop:
        asyncio.run_coroutine_threadsafe(broadcast_alert(alert), main_loop)

ids_engine = NetworkIDS(alert_callback=handle_sniffer_alert)

def start_sniffer_safe():
    try:
        ids_engine.start()
    except PermissionError:
        print("[INFO] Running in Cloud Demo Mode (raw socket sniffing disabled).")

@app.on_event("startup")
async def startup_event():
    global main_loop
    main_loop = asyncio.get_running_loop()
    threading.Thread(target=start_sniffer_safe, daemon=True).start()

@app.get("/")
def health_check():
    return {"status": "NetGuard IDS running 24x7"}

@app.get("/api/stats")
def get_stats():
    return {"protocols": ids_engine.stats, "recent_alerts": alert_history[:50]}

@app.post("/api/simulate/{attack_type}")
async def simulate_cloud_attack(attack_type: str):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    if attack_type == "port-scan":
        ids_engine.stats["TCP"] += 25
        alert = {
            "timestamp": now,
            "type": "PORT_SCAN",
            "severity": "HIGH",
            "src_ip": "185.220.101.42",
            "details": "Scanned 25 distinct TCP ports within 10s window",
        }
    else:
        ids_engine.stats["ARP"] += 2
        alert = {
            "timestamp": now,
            "type": "ARP_SPOOFING",
            "severity": "CRITICAL",
            "src_ip": "192.168.1.50",
            "details": "MAC changed from aa:bb:cc:11:22:33 to de:ad:be:ef:00:01",
        }
    await broadcast_alert(alert)
    return {"triggered": alert}

@app.websocket("/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    connected_clients.append(websocket)
    try:
        while True:
            await websocket.send_json({"event": "STATS", "data": ids_engine.stats})
            await asyncio.sleep(2)
    except WebSocketDisconnect:
        if websocket in connected_clients:
            connected_clients.remove(websocket)

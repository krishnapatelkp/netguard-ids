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
            connected_clients.remove(ws)

def handle_sniffer_alert(alert: dict):
    if main_loop:
        asyncio.run_coroutine_threadsafe(broadcast_alert(alert), main_loop)

ids_engine = NetworkIDS(alert_callback=handle_sniffer_alert)

@app.on_event("startup")
async def startup_event():
    global main_loop
    main_loop = asyncio.get_running_loop()
    sniffer_thread = threading.Thread(target=ids_engine.start, daemon=True)
    sniffer_thread.start()

@app.get("/")
def health_check():
    return {"status": "NetGuard IDS running"}

@app.get("/api/stats")
def get_stats():
    return {"protocols": ids_engine.stats, "recent_alerts": alert_history[:50]}

@app.websocket("/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    connected_clients.append(websocket)
    try:
        while True:
            await websocket.send_json({"event": "STATS", "data": ids_engine.stats})
            await asyncio.sleep(2)
    except WebSocketDisconnect:
        connected_clients.remove(websocket)

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
import os

app = FastAPI()

frontend_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "frontend")
index_path = os.path.join(frontend_dir, "index.html")

@app.get("/")
async def get():
    with open(index_path, "r", encoding="utf-8") as f:
        html_content = f.read()
    return HTMLResponse(content=html_content)

@app.websocket("/ws/transfer")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            data = await websocket.receive_bytes()
            # Tracer logic: just send back Ack
            await websocket.send_bytes(b"Ack: " + data)
    except WebSocketDisconnect:
        pass

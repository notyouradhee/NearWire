import json
import os
import tempfile
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse

from nearwire import __version__

app = FastAPI()

CLIENT_WEB_DIR = Path(__file__).resolve().parent.parent / "client_web"
INDEX_PATH = CLIENT_WEB_DIR / "index.html"
UPLOAD_DIR = os.path.join(tempfile.gettempdir(), "nearwire_uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)


def sanitize_filename(filename: str) -> str:
    # Basic path traversal mitigation (T-01-01)
    if not filename or ".." in filename or "/" in filename or "\\" in filename:
        raise ValueError("Invalid filename")
    base = os.path.basename(filename)
    if not base or base in (".", ".."):
        raise ValueError("Invalid filename")
    return base


@app.get("/api/v1/health")
async def health():
    return {"status": "ok", "version": __version__}


@app.get("/")
async def get():
    with open(INDEX_PATH, "r", encoding="utf-8") as f:
        html_content = f.read()
    return HTMLResponse(content=html_content)


@app.websocket("/ws/transfer")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    current_upload_file = None
    current_upload_handle = None
    try:
        while True:
            message = await websocket.receive()
            if message.get("type") == "websocket.disconnect":
                break
            if "text" in message:
                ctrl = json.loads(message["text"])
                action = ctrl.get("action")
                if action == "upload_start":
                    try:
                        fname = sanitize_filename(ctrl.get("filename", ""))
                    except ValueError as e:
                        await websocket.send_text(json.dumps({"status": "error", "message": str(e)}))
                        continue
                    os.makedirs(UPLOAD_DIR, exist_ok=True)
                    filepath = os.path.join(UPLOAD_DIR, fname)
                    if current_upload_handle:
                        current_upload_handle.close()
                    current_upload_handle = open(filepath, "wb")
                    current_upload_file = fname
                    await websocket.send_text(json.dumps({"status": "upload_ready", "filename": fname}))
                elif action == "upload_end":
                    if current_upload_handle:
                        current_upload_handle.close()
                        current_upload_handle = None
                    await websocket.send_text(json.dumps({"status": "upload_complete", "filename": current_upload_file}))
                    current_upload_file = None
                elif action == "download_request":
                    try:
                        fname = sanitize_filename(ctrl.get("filename", ""))
                    except ValueError as e:
                        await websocket.send_text(json.dumps({"status": "error", "message": str(e)}))
                        continue
                    filepath = os.path.join(UPLOAD_DIR, fname)
                    if not os.path.exists(filepath):
                        await websocket.send_text(json.dumps({"status": "error", "message": "File not found"}))
                        continue
                    size = os.path.getsize(filepath)
                    await websocket.send_text(json.dumps({"status": "download_start", "filename": fname, "size": size}))
                    with open(filepath, "rb") as f:
                        while True:
                            chunk = f.read(65536)
                            if not chunk:
                                break
                            await websocket.send_bytes(chunk)
                    await websocket.send_text(json.dumps({"status": "download_end", "filename": fname}))
            elif "bytes" in message:
                data = message["bytes"]
                if current_upload_handle:
                    current_upload_handle.write(data)
                else:
                    # Tracer fallback
                    await websocket.send_bytes(b"Ack: " + data)
    except WebSocketDisconnect:
        pass
    finally:
        if current_upload_handle:
            current_upload_handle.close()

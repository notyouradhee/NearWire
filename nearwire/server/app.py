"""FastAPI application factory for NearWire."""

import os
from pathlib import Path
import tempfile
from typing import Optional

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from nearwire.core.state import SessionManager
from nearwire.core.transfer import sanitize_filename
from nearwire.server import routes_api, routes_ws
from nearwire.server.security import (
    HandshakeRateLimiter,
    HostHeaderMiddleware,
    TransferLimits,
)

CLIENT_WEB_DIR = Path(__file__).resolve().parent.parent / "client_web"
INDEX_PATH = CLIENT_WEB_DIR / "index.html"
UPLOAD_DIR = os.path.join(tempfile.gettempdir(), "nearwire_uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

DEFAULT_ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]", "testserver"})


def create_app(
    session_manager: Optional[SessionManager] = None,
    upload_dir: Optional[str] = None,
    handshake_timeout: float = 5.0,
    sas_timeout: float = 120.0,
    limits: Optional[TransferLimits] = None,
    rate_limiter: Optional[HandshakeRateLimiter] = None,
    allowed_hosts: Optional[set[str]] = None,
) -> FastAPI:
    """Create and configure the NearWire FastAPI application."""
    application = FastAPI(title="NearWire")
    application.state.session_manager = session_manager or SessionManager()
    application.state.upload_dir = upload_dir
    application.state.handshake_timeout = handshake_timeout
    application.state.sas_timeout = sas_timeout
    application.state.limits = limits or TransferLimits()
    application.state.rate_limiter = rate_limiter or HandshakeRateLimiter()

    hosts = set(allowed_hosts) if allowed_hosts is not None else set(DEFAULT_ALLOWED_HOSTS)
    application.state.allowed_hosts = hosts
    application.add_middleware(HostHeaderMiddleware, allowed_hosts=hosts)

    application.include_router(routes_api.router)
    application.include_router(routes_ws.router)

    js_dir = CLIENT_WEB_DIR / "js"
    css_dir = CLIENT_WEB_DIR / "css"
    if js_dir.is_dir():
        application.mount("/js", StaticFiles(directory=str(js_dir)), name="js")
    if css_dir.is_dir():
        application.mount("/css", StaticFiles(directory=str(css_dir)), name="css")

    @application.get("/")
    async def get_index():
        with open(INDEX_PATH, "r", encoding="utf-8") as f:
            html_content = f.read()
        return HTMLResponse(content=html_content)

    return application


app = create_app()

__all__ = [
    "app",
    "create_app",
    "sanitize_filename",
    "UPLOAD_DIR",
    "CLIENT_WEB_DIR",
    "INDEX_PATH",
    "DEFAULT_ALLOWED_HOSTS",
]

"""HTTP API endpoints for health diagnostics and loopback-only SAS session control."""

from fastapi import APIRouter, HTTPException, Request

from nearwire import __version__
from nearwire.core.state import SessionManager, StateTransitionError
from nearwire.server.security import TransferLimits

router = APIRouter(prefix="/api/v1")

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})


def _require_loopback(request: Request) -> None:
    if request.client is None or request.client.host not in _LOOPBACK_HOSTS:
        raise HTTPException(status_code=403, detail="Loopback access only")


def _get_manager(request: Request) -> SessionManager:
    return request.app.state.session_manager


@router.get("/health")
async def health():
    return {"status": "ok", "version": __version__}


@router.post("/sessions")
async def create_session(request: Request):
    _require_loopback(request)
    manager = _get_manager(request)
    session, _ = manager.create_session()
    pairing_url = manager.build_pairing_url(str(request.base_url), session.session_id)
    return {
        "session_id": session.session_id,
        "status": session.status,
        "pairing_url": pairing_url,
    }


@router.get("/sessions/{session_id}")
async def get_session(session_id: str, request: Request):
    _require_loopback(request)
    manager = _get_manager(request)
    session = manager.get_session(session_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")
    return session.model_dump(mode="json")


@router.post("/sessions/{session_id}/approve")
async def approve_session(session_id: str, request: Request):
    _require_loopback(request)
    manager = _get_manager(request)
    try:
        session = manager.approve_session(session_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Session not found") from exc
    except StateTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"session_id": session_id, "status": session.status}


@router.post("/sessions/{session_id}/reject")
async def reject_session(session_id: str, request: Request):
    _require_loopback(request)
    manager = _get_manager(request)
    try:
        session = manager.reject_session(session_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Session not found") from exc
    except StateTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"session_id": session_id, "status": session.status}


@router.get("/sessions/{session_id}/messages")
async def get_session_messages(session_id: str, request: Request):
    _require_loopback(request)
    manager = _get_manager(request)
    try:
        messages = manager.get_text_inbox(session_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Session not found") from exc
    return {"session_id": session_id, "messages": messages}


@router.post("/sessions/{session_id}/text")
async def send_session_text(session_id: str, request: Request):
    _require_loopback(request)
    manager = _get_manager(request)
    limits: TransferLimits = getattr(request.app.state, "limits", TransferLimits())
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON body") from exc
    if not isinstance(body, dict) or not isinstance(body.get("text"), str):
        raise HTTPException(status_code=400, detail="Field 'text' must be a string")
    text = body["text"]
    if len(text.encode("utf-8")) > limits.max_text_bytes:
        raise HTTPException(status_code=413, detail="Text message exceeds maximum size")
    try:
        manager.enqueue_outbound_text(session_id, text)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Session not found") from exc
    except StateTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"status": "queued", "length": len(text)}

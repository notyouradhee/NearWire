"""Encrypted WebSocket handshake, SAS approval gate, and chunked transfer handler."""

import asyncio
import json
import math
import os

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from nearwire.core.crypto import CryptoError, b64url_decode, b64url_encode
from nearwire.core.framing import FRAME_CONTROL
from nearwire.core.state import SessionManager, StateTransitionError

router = APIRouter()

_DEFAULT_CHUNK_SIZE = 65536
_MIN_CHUNK_SIZE = 1024
_MAX_CHUNK_SIZE = 4 * 1024 * 1024


def sanitize_filename(filename: str) -> str:
    """Reject empty names, path traversal tokens, separators, and control characters."""
    if not isinstance(filename, str) or not filename:
        raise ValueError("Invalid filename")
    if ".." in filename or "/" in filename or "\\" in filename:
        raise ValueError("Invalid filename")
    if any(ord(c) < 32 for c in filename):
        raise ValueError("Invalid filename")
    base = os.path.basename(filename)
    if not base or base in (".", ".."):
        raise ValueError("Invalid filename")
    return base


def _get_upload_dir(websocket: WebSocket) -> str:
    configured = getattr(websocket.app.state, "upload_dir", None)
    if configured is not None:
        return configured
    from nearwire.server import app as app_module

    return app_module.UPLOAD_DIR


def _fail_session(manager: SessionManager, session_id: str) -> None:
    session = manager.get_session(session_id)
    if session is None or session.status in ("COMPLETED", "FAILED"):
        return
    try:
        manager.transition(session_id, "FAILED")
    except StateTransitionError:
        pass


async def _send_error_and_close(websocket: WebSocket, code: str, message: str) -> None:
    try:
        await websocket.send_text(json.dumps({"type": "ERROR", "code": code, "message": message}))
    except Exception:
        pass
    try:
        await websocket.close(code=1008)
    except Exception:
        pass


async def _send_encrypted_error(websocket: WebSocket, channel, code: str, message: str) -> None:
    frame = channel.encrypt_control({"type": "ERROR", "code": code, "message": message})
    await websocket.send_bytes(frame)


async def _close_fail_closed(websocket: WebSocket, manager: SessionManager, session_id: str) -> None:
    _fail_session(manager, session_id)
    try:
        await websocket.close(code=1008)
    except Exception:
        pass


def _cleanup_partial_uploads(active_uploads: dict[int, dict]) -> None:
    for entry in active_uploads.values():
        handle = entry.get("handle")
        if handle is not None and not handle.closed:
            try:
                handle.close()
            except OSError:
                pass
        if not entry.get("final_received", False):
            path = entry.get("path")
            if path and os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
    active_uploads.clear()


@router.websocket("/ws/{session_id}")
async def websocket_session_endpoint(websocket: WebSocket, session_id: str):
    await websocket.accept()
    manager: SessionManager = websocket.app.state.session_manager
    handshake_timeout: float = getattr(websocket.app.state, "handshake_timeout", 5.0)
    sas_timeout: float = getattr(websocket.app.state, "sas_timeout", 120.0)

    session = manager.get_session(session_id)
    secrets = manager.get_secrets(session_id)
    if session is None or secrets is None or manager.is_expired(session_id) or session.status != "PAIRING":
        await _send_error_and_close(websocket, "INVALID_SESSION", "Invalid or expired session")
        return

    # --- Phase A: CLIENT_HELLO / SERVER_HELLO handshake ---
    try:
        hello_msg = await asyncio.wait_for(websocket.receive(), timeout=handshake_timeout)
        if hello_msg.get("type") == "websocket.disconnect":
            _fail_session(manager, session_id)
            return
        if "text" not in hello_msg or hello_msg["text"] is None:
            raise CryptoError("Expected text CLIENT_HELLO message")
        data = json.loads(hello_msg["text"])
        if not isinstance(data, dict) or data.get("type") != "CLIENT_HELLO":
            raise CryptoError("Expected CLIENT_HELLO message")
        if data.get("session_id") != session_id:
            raise CryptoError("Session ID mismatch in CLIENT_HELLO")
        client_pub = b64url_decode(data.get("client_public_key", ""))
        proof = b64url_decode(data.get("proof", ""))
        device_name = str(data.get("device_name", "Unknown device"))[:128]
        manager.complete_client_hello(session_id, client_pub, proof, device_name)
    except (asyncio.TimeoutError, json.JSONDecodeError, ValueError, TypeError, CryptoError) as exc:
        _fail_session(manager, session_id)
        await _send_error_and_close(websocket, "HANDSHAKE_FAILED", str(exc) or "Handshake failed")
        return

    await websocket.send_text(
        json.dumps(
            {
                "type": "SERVER_HELLO",
                "host_public_key": b64url_encode(secrets.host_pub),
                "protocol_version": 1,
            }
        )
    )

    # --- Phase B: Host SAS approval gate ---
    approval_task = asyncio.create_task(manager.wait_for_approval(session_id, timeout=sas_timeout))
    recv_task = asyncio.create_task(websocket.receive())
    try:
        done, pending = await asyncio.wait(
            {approval_task, recv_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, WebSocketDisconnect):
                pass
            except Exception:
                pass

        if recv_task in done:
            try:
                early_msg = recv_task.result()
            except WebSocketDisconnect:
                _fail_session(manager, session_id)
                return
            if early_msg.get("type") == "websocket.disconnect":
                _fail_session(manager, session_id)
                return
            _fail_session(manager, session_id)
            await _send_error_and_close(
                websocket,
                "PROTOCOL_VIOLATION",
                "Data sent before SAS confirmation",
            )
            return

        approved = approval_task.result()
        if not approved:
            _fail_session(manager, session_id)
            await _send_error_and_close(websocket, "SAS_REJECTED", "Pairing rejected or timed out")
            return
    except WebSocketDisconnect:
        _fail_session(manager, session_id)
        return

    await websocket.send_text(json.dumps({"type": "SAS_CONFIRMED"}))

    # --- Phase C: Encrypted post-handshake loop (D-02-02) ---
    channel = secrets.channel
    if channel is None:
        await _close_fail_closed(websocket, manager, session_id)
        return

    active_uploads: dict[int, dict] = {}
    upload_dir = _get_upload_dir(websocket)
    try:
        while True:
            message = await websocket.receive()
            if message.get("type") == "websocket.disconnect":
                break
            if message.get("text") is not None:
                # Plaintext frames are strictly forbidden after AUTHENTICATED
                await _close_fail_closed(websocket, manager, session_id)
                return
            raw_bytes = message.get("bytes")
            if raw_bytes is None:
                await _close_fail_closed(websocket, manager, session_id)
                return

            try:
                header, payload = channel.decrypt(raw_bytes)
            except CryptoError:
                await _close_fail_closed(websocket, manager, session_id)
                return

            if header.frame_type == FRAME_CONTROL:
                msg_type = payload.get("type")
                if msg_type == "FILE_MANIFEST":
                    files = payload.get("files")
                    if not isinstance(files, list) or not files:
                        await _send_encrypted_error(websocket, channel, "BAD_MANIFEST", "Empty or invalid manifest")
                        continue
                    os.makedirs(upload_dir, exist_ok=True)
                    for item in files:
                        if not isinstance(item, dict):
                            await _send_encrypted_error(websocket, channel, "BAD_MANIFEST", "Invalid file entry")
                            continue
                        file_id = item.get("file_id")
                        if isinstance(file_id, bool) or not isinstance(file_id, int) or not (1 <= file_id <= 0xFFFFFFFF):
                            await _send_encrypted_error(websocket, channel, "BAD_MANIFEST", "Invalid file_id")
                            continue
                        if file_id in active_uploads:
                            await _send_encrypted_error(websocket, channel, "BAD_MANIFEST", "Duplicate active file_id")
                            continue
                        try:
                            fname = sanitize_filename(item.get("name", ""))
                        except ValueError as exc:
                            await _send_encrypted_error(websocket, channel, "INVALID_FILENAME", str(exc))
                            continue
                        size_bytes = item.get("size_bytes", 0)
                        if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
                            await _send_encrypted_error(websocket, channel, "BAD_MANIFEST", "Invalid size_bytes")
                            continue
                        total_chunks = item.get("total_chunks", 0)
                        if size_bytes == 0:
                            total_chunks = 1
                        if isinstance(total_chunks, bool) or not isinstance(total_chunks, int) or total_chunks < 1:
                            await _send_encrypted_error(websocket, channel, "BAD_MANIFEST", "Invalid total_chunks")
                            continue

                        filepath = os.path.join(upload_dir, fname)
                        handle = open(filepath, "wb")
                        active_uploads[file_id] = {
                            "path": filepath,
                            "handle": handle,
                            "expected_chunk": 0,
                            "total_chunks": total_chunks,
                            "final_received": False,
                            "size_bytes": size_bytes,
                        }
                        if session.status == "AUTHENTICATED":
                            manager.transition(session_id, "TRANSFERRING")
                        accept_frame = channel.encrypt_control({"type": "FILE_ACCEPT", "file_id": file_id})
                        await websocket.send_bytes(accept_frame)

                elif msg_type == "TRANSFER_DONE":
                    file_id = payload.get("file_id")
                    entry = active_uploads.get(file_id)
                    if entry is not None and not entry.get("final_received", False):
                        # Client claims done before sending FLAG_FINAL / expected chunks
                        await _close_fail_closed(websocket, manager, session_id)
                        return

                elif msg_type == "LIST_FILES":
                    os.makedirs(upload_dir, exist_ok=True)
                    names = sorted(
                        name
                        for name in os.listdir(upload_dir)
                        if os.path.isfile(os.path.join(upload_dir, name))
                    )
                    await websocket.send_bytes(channel.encrypt_control({"type": "FILE_LIST", "files": names}))

                elif msg_type == "DOWNLOAD_REQUEST":
                    try:
                        fname = sanitize_filename(payload.get("filename", ""))
                    except ValueError as exc:
                        await _send_encrypted_error(websocket, channel, "INVALID_FILENAME", str(exc))
                        continue
                    file_id = payload.get("file_id", 1)
                    if isinstance(file_id, bool) or not isinstance(file_id, int) or not (1 <= file_id <= 0xFFFFFFFF):
                        await _send_encrypted_error(websocket, channel, "BAD_REQUEST", "Invalid file_id")
                        continue
                    chunk_size = payload.get("chunk_size", _DEFAULT_CHUNK_SIZE)
                    if (
                        isinstance(chunk_size, bool)
                        or not isinstance(chunk_size, int)
                        or not (_MIN_CHUNK_SIZE <= chunk_size <= _MAX_CHUNK_SIZE)
                    ):
                        await _send_encrypted_error(websocket, channel, "BAD_REQUEST", "Invalid chunk_size")
                        continue

                    filepath = os.path.join(upload_dir, fname)
                    if not os.path.isfile(filepath):
                        await _send_encrypted_error(websocket, channel, "NOT_FOUND", "File not found")
                        continue

                    size_bytes = os.path.getsize(filepath)
                    total_chunks = max(1, math.ceil(size_bytes / chunk_size))
                    if session.status == "AUTHENTICATED":
                        manager.transition(session_id, "TRANSFERRING")

                    manifest = {
                        "type": "FILE_MANIFEST",
                        "files": [
                            {
                                "file_id": file_id,
                                "name": fname,
                                "size_bytes": size_bytes,
                                "mime_type": "application/octet-stream",
                                "chunk_size": chunk_size,
                                "total_chunks": total_chunks,
                            }
                        ],
                    }
                    await websocket.send_bytes(channel.encrypt_control(manifest))

                    if size_bytes == 0:
                        await websocket.send_bytes(channel.encrypt_data(file_id, 0, b"", is_final=True))
                    else:
                        with open(filepath, "rb") as f:
                            for idx in range(total_chunks):
                                chunk = f.read(chunk_size)
                                is_final = idx == total_chunks - 1
                                await websocket.send_bytes(
                                    channel.encrypt_data(file_id, idx, chunk, is_final=is_final)
                                )

                    await websocket.send_bytes(channel.encrypt_control({"type": "TRANSFER_DONE", "file_id": file_id}))
                    if session.status == "TRANSFERRING" and not active_uploads:
                        manager.transition(session_id, "AUTHENTICATED")

                else:
                    await _send_encrypted_error(websocket, channel, "UNKNOWN_MESSAGE", f"Unsupported type: {msg_type}")

            else:
                # FRAME_DATA
                entry = active_uploads.get(header.file_id)
                if entry is None or header.chunk_index != entry["expected_chunk"]:
                    await _close_fail_closed(websocket, manager, session_id)
                    return

                entry["handle"].write(payload)
                entry["expected_chunk"] += 1

                if header.is_final:
                    if entry["expected_chunk"] != entry["total_chunks"]:
                        await _close_fail_closed(websocket, manager, session_id)
                        return
                    entry["handle"].close()
                    entry["final_received"] = True
                    del active_uploads[header.file_id]
                    await websocket.send_bytes(
                        channel.encrypt_control({"type": "TRANSFER_DONE", "file_id": header.file_id})
                    )
                    if session.status == "TRANSFERRING" and not active_uploads:
                        manager.transition(session_id, "AUTHENTICATED")
                elif entry["expected_chunk"] >= entry["total_chunks"]:
                    # Reached expected chunk count without FLAG_FINAL
                    await _close_fail_closed(websocket, manager, session_id)
                    return

    except WebSocketDisconnect:
        pass
    finally:
        _cleanup_partial_uploads(active_uploads)

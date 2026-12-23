"""Encrypted WebSocket handshake, SAS approval gate, and hardened streaming handler."""

import asyncio
import json
import os

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from nearwire.core.crypto import CryptoError, b64url_decode, b64url_encode
from nearwire.core.framing import FRAME_CONTROL
from nearwire.core.state import SessionManager, StateTransitionError
from nearwire.core.transfer import (
    StreamingFileReader,
    StreamingFileWriter,
    TransferError,
    sanitize_filename,
)
from nearwire.server.security import HandshakeRateLimiter, TransferLimits

router = APIRouter()

_DEFAULT_CHUNK_SIZE = 65536
_MIN_CHUNK_SIZE = 1024
_MAX_CHUNK_SIZE = 4 * 1024 * 1024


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


def _abort_active_uploads(active_uploads: dict[int, StreamingFileWriter]) -> None:
    for writer in active_uploads.values():
        writer.abort()
    active_uploads.clear()


@router.websocket("/ws/{session_id}")
async def websocket_session_endpoint(websocket: WebSocket, session_id: str):
    await websocket.accept()
    manager: SessionManager = websocket.app.state.session_manager
    limits: TransferLimits = getattr(websocket.app.state, "limits", TransferLimits())
    rate_limiter: HandshakeRateLimiter = getattr(websocket.app.state, "rate_limiter", HandshakeRateLimiter())
    handshake_timeout: float = getattr(websocket.app.state, "handshake_timeout", 5.0)
    sas_timeout: float = getattr(websocket.app.state, "sas_timeout", 120.0)
    client_ip = websocket.client.host if websocket.client is not None else "unknown"

    if rate_limiter.is_blocked(client_ip):
        await _send_error_and_close(websocket, "RATE_LIMITED", "Too many failed handshakes; try again later")
        return

    session = manager.get_session(session_id)
    secrets = manager.get_secrets(session_id)
    if session is None or secrets is None or manager.is_expired(session_id) or session.status != "PAIRING":
        rate_limiter.record_failure(client_ip)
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
        rate_limiter.record_failure(client_ip)
        _fail_session(manager, session_id)
        await _send_error_and_close(websocket, "HANDSHAKE_FAILED", str(exc) or "Handshake failed")
        return

    rate_limiter.record_success(client_ip)
    await websocket.send_text(
        json.dumps(
            {
                "type": "SERVER_HELLO",
                "host_public_key": b64url_encode(secrets.host_pub),
                "protocol_version": 1,
                "mobile_receive_warn_bytes": limits.mobile_receive_warn_bytes,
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

    active_uploads: dict[int, StreamingFileWriter] = {}
    session_declared_bytes = 0
    upload_dir = _get_upload_dir(websocket)
    outbound_queue = manager.bind_outbound_queue(session_id)
    recv_task: asyncio.Task | None = None
    outbox_task: asyncio.Task | None = None
    try:
        recv_task = asyncio.create_task(websocket.receive())
        outbox_task = asyncio.create_task(outbound_queue.get())
        while True:
            done, _ = await asyncio.wait(
                {recv_task, outbox_task},
                return_when=asyncio.FIRST_COMPLETED,
            )

            if outbox_task in done:
                out_msg = outbox_task.result()
                outbox_task = asyncio.create_task(outbound_queue.get())
                await websocket.send_bytes(channel.encrypt_control(out_msg))

            if recv_task not in done:
                continue

            message = recv_task.result()
            if message.get("type") == "websocket.disconnect":
                recv_task = None
                break
            recv_task = asyncio.create_task(websocket.receive())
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
                    encoded_len = len(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
                    if encoded_len > limits.max_manifest_bytes:
                        await _send_encrypted_error(
                            websocket, channel, "LIMIT_EXCEEDED", "Manifest exceeds maximum size"
                        )
                        continue
                    files = payload.get("files")
                    if not isinstance(files, list) or not files:
                        await _send_encrypted_error(websocket, channel, "BAD_MANIFEST", "Empty or invalid manifest")
                        continue
                    if len(files) > limits.max_files_per_manifest:
                        await _send_encrypted_error(
                            websocket, channel, "LIMIT_EXCEEDED", "Too many files in manifest"
                        )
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
                        if size_bytes > limits.max_file_size_bytes:
                            await _send_encrypted_error(
                                websocket, channel, "LIMIT_EXCEEDED", "File exceeds maximum allowed size"
                            )
                            continue
                        if session_declared_bytes + size_bytes > limits.max_total_session_bytes:
                            await _send_encrypted_error(
                                websocket, channel, "LIMIT_EXCEEDED", "Session transfer limit exceeded"
                            )
                            continue
                        total_chunks = item.get("total_chunks", 0)
                        if size_bytes == 0:
                            total_chunks = 1
                        expected_sha256 = item.get("sha256", "")
                        try:
                            writer = StreamingFileWriter(
                                dest_dir=upload_dir,
                                file_id=file_id,
                                filename=fname,
                                declared_size=size_bytes,
                                total_chunks=total_chunks,
                                expected_sha256=expected_sha256 if isinstance(expected_sha256, str) else "",
                                max_file_size=limits.max_file_size_bytes,
                            )
                        except (TransferError, ValueError) as exc:
                            code = exc.code if isinstance(exc, TransferError) else "BAD_MANIFEST"
                            await _send_encrypted_error(websocket, channel, code, str(exc))
                            continue

                        active_uploads[file_id] = writer
                        session_declared_bytes += size_bytes
                        if session.status == "AUTHENTICATED":
                            manager.transition(session_id, "TRANSFERRING")
                        accept_frame = channel.encrypt_control({"type": "FILE_ACCEPT", "file_id": file_id})
                        await websocket.send_bytes(accept_frame)

                elif msg_type == "TRANSFER_DONE":
                    file_id = payload.get("file_id")
                    writer = active_uploads.get(file_id)
                    if writer is None:
                        await _send_encrypted_error(websocket, channel, "BAD_REQUEST", "Unknown active transfer")
                        continue
                    reported_sha = payload.get("sha256", "")
                    try:
                        final_path, actual_sha = writer.finalize(
                            reported_sha256=reported_sha if isinstance(reported_sha, str) else "",
                            require_sha256=True,
                        )
                    except TransferError as exc:
                        active_uploads.pop(file_id, None)
                        await _send_encrypted_error(websocket, channel, exc.code, exc.message)
                        await _close_fail_closed(websocket, manager, session_id)
                        return

                    active_uploads.pop(file_id, None)
                    await websocket.send_bytes(
                        channel.encrypt_control(
                            {
                                "type": "TRANSFER_DONE",
                                "file_id": file_id,
                                "saved_name": final_path.name,
                                "sha256": actual_sha,
                            }
                        )
                    )
                    if session.status == "TRANSFERRING" and not active_uploads:
                        manager.transition(session_id, "AUTHENTICATED")

                elif msg_type == "LIST_FILES":
                    os.makedirs(upload_dir, exist_ok=True)
                    names = sorted(
                        name
                        for name in os.listdir(upload_dir)
                        if not name.startswith(".")
                        and not name.lower().endswith(".part")
                        and os.path.isfile(os.path.join(upload_dir, name))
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

                    reader = StreamingFileReader(filepath, chunk_size=chunk_size)
                    if session.status == "AUTHENTICATED":
                        manager.transition(session_id, "TRANSFERRING")

                    manifest = {
                        "type": "FILE_MANIFEST",
                        "files": [
                            {
                                "file_id": file_id,
                                "name": fname,
                                "size_bytes": reader.size_bytes,
                                "mime_type": "application/octet-stream",
                                "chunk_size": chunk_size,
                                "total_chunks": reader.total_chunks,
                            }
                        ],
                    }
                    await websocket.send_bytes(channel.encrypt_control(manifest))

                    for idx, chunk, is_final in reader.iter_chunks():
                        await websocket.send_bytes(channel.encrypt_data(file_id, idx, chunk, is_final=is_final))

                    await websocket.send_bytes(
                        channel.encrypt_control(
                            {
                                "type": "TRANSFER_DONE",
                                "file_id": file_id,
                                "sha256": reader.hexdigest(),
                            }
                        )
                    )
                    if session.status == "TRANSFERRING" and not active_uploads:
                        manager.transition(session_id, "AUTHENTICATED")

                elif msg_type == "TEXT_MESSAGE":
                    text = payload.get("text")
                    if not isinstance(text, str):
                        await _send_encrypted_error(websocket, channel, "BAD_REQUEST", "Text must be a string")
                        continue
                    if len(text.encode("utf-8")) > limits.max_text_bytes:
                        await _send_encrypted_error(
                            websocket, channel, "LIMIT_EXCEEDED", "Text message exceeds maximum size"
                        )
                        continue
                    manager.record_incoming_text(session_id, text)
                    await websocket.send_bytes(
                        channel.encrypt_control({"type": "TEXT_ACK", "length": len(text)})
                    )

                else:
                    await _send_encrypted_error(websocket, channel, "UNKNOWN_MESSAGE", f"Unsupported type: {msg_type}")

            else:
                # FRAME_DATA
                writer = active_uploads.get(header.file_id)
                if writer is None:
                    await _close_fail_closed(websocket, manager, session_id)
                    return
                try:
                    writer.write_chunk(header.chunk_index, payload, header.is_final)
                except TransferError as exc:
                    active_uploads.pop(header.file_id, None)
                    await _send_encrypted_error(websocket, channel, exc.code, exc.message)
                    await _close_fail_closed(websocket, manager, session_id)
                    return

    except WebSocketDisconnect:
        pass
    finally:
        for task in (recv_task, outbox_task):
            if task is not None and not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, WebSocketDisconnect):
                    pass
                except Exception:
                    pass
        _abort_active_uploads(active_uploads)

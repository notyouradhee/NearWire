"""Streaming file I/O, atomic .part promotion, collision auto-rename, and SHA-256 verification."""

import ctypes
from collections.abc import Iterator
import hashlib
import hmac
import math
import os
from pathlib import Path
import re
import sys
from typing import Optional
import uuid

WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_MAX_COLLISION_INDEX = 10_000


class TransferError(ValueError):
    """Structured error raised during streaming file transfer validation or finalization."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def sanitize_filename(filename: str) -> str:
    """Validate and sanitize an incoming filename to prevent traversal and OS edge cases."""
    if not isinstance(filename, str) or not filename:
        raise ValueError("Invalid filename")
    if ".." in filename or "/" in filename or "\\" in filename:
        raise ValueError("Invalid filename")
    if any(ord(c) < 32 or ord(c) == 127 for c in filename):
        raise ValueError("Invalid filename")
    if filename.endswith((".", " ")):
        raise ValueError("Invalid filename")
    if len(filename.encode("utf-8")) > 255:
        raise ValueError("Invalid filename")
    base = os.path.basename(filename)
    if not base or base in (".", ".."):
        raise ValueError("Invalid filename")
    # Reject reserved internal temp suffix and Windows device names
    if base.lower().endswith(".part"):
        raise ValueError("Invalid filename")
    stem = base.split(".", 1)[0].upper()
    if stem in WINDOWS_RESERVED_NAMES:
        raise ValueError("Invalid filename")
    return base


def confine_path(dest_dir: Path, filename: str) -> Path:
    """Sanitize filename and guarantee the resolved path stays inside dest_dir."""
    safe = sanitize_filename(filename)
    root = dest_dir.resolve()
    candidate = (root / safe).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ValueError("Path escapes destination directory") from exc
    return candidate


def resolve_collision_path(dest_dir: Path, filename: str) -> Path:
    """Return a non-colliding path in dest_dir using `stem (N).ext` auto-renaming (D-03-02)."""
    candidate = confine_path(dest_dir, filename)
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    for i in range(1, _MAX_COLLISION_INDEX + 1):
        renamed = confine_path(dest_dir, f"{stem} ({i}){suffix}")
        if not renamed.exists():
            return renamed
    raise TransferError("COLLISION_LIMIT", f"Too many colliding files for {filename!r}")


def _validate_sha256_hex(value: str) -> str:
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        raise TransferError("HASH_MISMATCH", "Invalid SHA-256 format")
    return value.lower()


class StreamingFileWriter:
    """Streams chunks into a unique .part file, hashing incrementally in a single pass."""

    def __init__(
        self,
        dest_dir: Path | str,
        file_id: int,
        filename: str,
        declared_size: int,
        total_chunks: int,
        expected_sha256: str = "",
        max_file_size: Optional[int] = None,
    ) -> None:
        self.dest_dir = Path(dest_dir)
        self.dest_dir.mkdir(parents=True, exist_ok=True)
        self.file_id = file_id
        self.filename = sanitize_filename(filename)

        if isinstance(declared_size, bool) or not isinstance(declared_size, int) or declared_size < 0:
            raise TransferError("BAD_MANIFEST", "Invalid declared_size")
        if max_file_size is not None and declared_size > max_file_size:
            raise TransferError("LIMIT_EXCEEDED", "File exceeds maximum allowed size")
        if isinstance(total_chunks, bool) or not isinstance(total_chunks, int) or total_chunks < 1:
            raise TransferError("BAD_MANIFEST", "Invalid total_chunks")

        self.declared_size = declared_size
        self.total_chunks = 1 if declared_size == 0 else total_chunks
        self.expected_sha256 = _validate_sha256_hex(expected_sha256) if expected_sha256 else ""

        self.part_path = self.dest_dir / f".nearwire_{file_id}_{uuid.uuid4().hex}.part"
        self._handle = open(self.part_path, "wb")
        self._hasher = hashlib.sha256()
        self.expected_chunk = 0
        self.bytes_written = 0
        self.final_received = False
        self.final_path: Optional[Path] = None
        self._closed = False

    def write_chunk(self, chunk_index: int, data: bytes, is_final: bool) -> None:
        if self._closed or self.final_received:
            raise TransferError("STREAM_CLOSED", "Cannot write to finalized or aborted stream")
        if chunk_index != self.expected_chunk:
            raise TransferError(
                "CHUNK_ORDER",
                f"Expected chunk {self.expected_chunk}, got {chunk_index}",
            )
        new_total = self.bytes_written + len(data)
        if new_total > self.declared_size:
            self.abort()
            raise TransferError("SIZE_EXCEEDED", "Received bytes exceed declared file size")

        self._handle.write(data)
        self._hasher.update(data)
        self.bytes_written = new_total
        self.expected_chunk += 1

        if is_final:
            if self.expected_chunk != self.total_chunks or self.bytes_written != self.declared_size:
                self.abort()
                raise TransferError("TRUNCATION_DETECTED", "Final flag arrived with incomplete data or chunks")
            self._handle.flush()
            self._handle.close()
            self._closed = True
            self.final_received = True
        elif self.expected_chunk >= self.total_chunks:
            self.abort()
            raise TransferError("TRUNCATION_DETECTED", "Missing final flag on last chunk")

    def finalize(self, reported_sha256: str = "", require_sha256: bool = True) -> tuple[Path, str]:
        if not self.final_received or self.bytes_written != self.declared_size:
            self.abort()
            raise TransferError("TRUNCATION_DETECTED", "Incomplete transfer on finalize")

        actual = self._hasher.hexdigest()
        norm_reported = ""
        if reported_sha256:
            try:
                norm_reported = _validate_sha256_hex(reported_sha256)
            except TransferError:
                self.abort()
                raise

        if require_sha256 and not self.expected_sha256 and not norm_reported:
            self.abort()
            raise TransferError("HASH_MISMATCH", "Missing SHA-256 checksum")

        if self.expected_sha256 and not hmac.compare_digest(actual, self.expected_sha256):
            self.abort()
            raise TransferError("HASH_MISMATCH", "SHA-256 does not match manifest hash")

        if norm_reported and not hmac.compare_digest(actual, norm_reported):
            self.abort()
            raise TransferError("HASH_MISMATCH", "SHA-256 does not match sender checksum")

        target = resolve_collision_path(self.dest_dir, self.filename)
        os.replace(self.part_path, target)
        self.final_path = target
        return target, actual

    def abort(self) -> None:
        if not self._closed:
            try:
                self._handle.close()
            except OSError:
                pass
            self._closed = True
        if self.part_path.exists():
            try:
                self.part_path.unlink()
            except OSError:
                pass


class StreamingFileReader:
    """Streams a file from disk in fixed chunks while computing its SHA-256 incrementally."""

    def __init__(self, path: Path | str, chunk_size: int = 65536) -> None:
        self.path = Path(path)
        self.chunk_size = chunk_size
        self.size_bytes = self.path.stat().st_size
        self.total_chunks = max(1, math.ceil(self.size_bytes / chunk_size))
        self._hasher = hashlib.sha256()

    def iter_chunks(self) -> Iterator[tuple[int, bytes, bool]]:
        if self.size_bytes == 0:
            yield 0, b"", True
            return
        with open(self.path, "rb") as f:
            for idx in range(self.total_chunks):
                chunk = f.read(self.chunk_size)
                self._hasher.update(chunk)
                yield idx, chunk, idx == self.total_chunks - 1

    def hexdigest(self) -> str:
        return self._hasher.hexdigest()


def get_process_rss_bytes() -> tuple[int, int]:
    """Return (current_rss_bytes, peak_rss_bytes) using only the Python stdlib."""
    if sys.platform == "win32":
        import ctypes.wintypes as w

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", w.DWORD),
                ("PageFaultCount", w.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = w.HANDLE
        psapi = ctypes.windll.psapi
        psapi.GetProcessMemoryInfo.argtypes = [
            w.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
            w.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = w.BOOL

        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        ok = psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(counters), counters.cb)
        if not ok:
            raise OSError("GetProcessMemoryInfo failed")
        return int(counters.WorkingSetSize), int(counters.PeakWorkingSetSize)

    import resource

    usage = resource.getrusage(resource.RUSAGE_SELF)
    scale = 1 if sys.platform == "darwin" else 1024
    peak = int(usage.ru_maxrss * scale)
    return peak, peak

"""Binary frame header encoding and decoding for NearWire encrypted frames.

Wire layout:
    [1 byte frame_type][4 bytes file_id][8 bytes chunk_index][1 byte flags][ciphertext][16 byte GCM tag]

All multi-byte integer fields are big-endian (network byte order).
The 14-byte header is included verbatim in the AES-GCM Additional Authenticated Data (AAD).
"""

from dataclasses import dataclass
import struct

FRAME_DATA = 0x01
FRAME_CONTROL = 0x02
VALID_FRAME_TYPES = frozenset({FRAME_DATA, FRAME_CONTROL})

FLAG_NONE = 0x00
FLAG_FINAL = 0x01
_ALLOWED_FLAGS_MASK = FLAG_FINAL

HEADER_FORMAT = ">BIQB"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 14 bytes
GCM_TAG_SIZE = 16

_MAX_UINT32 = 0xFFFFFFFF
_MAX_UINT64 = 0xFFFFFFFFFFFFFFFF


class FramingError(ValueError):
    """Raised when a binary frame header or frame payload is malformed."""


@dataclass(frozen=True, slots=True)
class FrameHeader:
    frame_type: int
    file_id: int
    chunk_index: int
    flags: int

    @property
    def is_final(self) -> bool:
        return bool(self.flags & FLAG_FINAL)


def pack_header(frame_type: int, file_id: int, chunk_index: int, flags: int = FLAG_NONE) -> bytes:
    """Validate and encode a 14-byte big-endian frame header."""
    if isinstance(frame_type, bool) or frame_type not in VALID_FRAME_TYPES:
        raise FramingError(f"Invalid frame_type: {frame_type!r}")
    if isinstance(file_id, bool) or not isinstance(file_id, int) or not (0 <= file_id <= _MAX_UINT32):
        raise FramingError(f"file_id out of uint32 range: {file_id!r}")
    if isinstance(chunk_index, bool) or not isinstance(chunk_index, int) or not (0 <= chunk_index <= _MAX_UINT64):
        raise FramingError(f"chunk_index out of uint64 range: {chunk_index!r}")
    if isinstance(flags, bool) or not isinstance(flags, int) or not (0 <= flags <= 0xFF):
        raise FramingError(f"flags out of uint8 range: {flags!r}")
    if flags & ~_ALLOWED_FLAGS_MASK:
        raise FramingError(f"Unknown flag bits set: 0x{flags:02x}")
    return struct.pack(HEADER_FORMAT, frame_type, file_id, chunk_index, flags)


def unpack_header(data: bytes) -> FrameHeader:
    """Decode and validate the leading 14-byte frame header."""
    if len(data) < HEADER_SIZE:
        raise FramingError(f"Truncated header: expected at least {HEADER_SIZE} bytes, got {len(data)}")
    frame_type, file_id, chunk_index, flags = struct.unpack(HEADER_FORMAT, data[:HEADER_SIZE])
    if frame_type not in VALID_FRAME_TYPES:
        raise FramingError(f"Invalid frame_type: 0x{frame_type:02x}")
    if flags & ~_ALLOWED_FLAGS_MASK:
        raise FramingError(f"Unknown flag bits set: 0x{flags:02x}")
    return FrameHeader(frame_type=frame_type, file_id=file_id, chunk_index=chunk_index, flags=flags)


def split_frame(raw: bytes) -> tuple[bytes, FrameHeader, bytes]:
    """Split a raw binary frame into (header_bytes, parsed_header, ciphertext_and_tag)."""
    min_size = HEADER_SIZE + GCM_TAG_SIZE
    if len(raw) < min_size:
        raise FramingError(f"Truncated frame: expected at least {min_size} bytes, got {len(raw)}")
    header_bytes = raw[:HEADER_SIZE]
    header = unpack_header(header_bytes)
    ciphertext_and_tag = raw[HEADER_SIZE:]
    return header_bytes, header, ciphertext_and_tag

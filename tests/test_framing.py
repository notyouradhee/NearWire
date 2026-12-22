import pytest

from nearwire.core.framing import (
    FLAG_FINAL,
    FLAG_NONE,
    FRAME_CONTROL,
    FRAME_DATA,
    GCM_TAG_SIZE,
    HEADER_SIZE,
    FrameHeader,
    FramingError,
    pack_header,
    split_frame,
    unpack_header,
)


def test_header_constants():
    assert HEADER_SIZE == 14
    assert GCM_TAG_SIZE == 16


def test_pack_unpack_roundtrip():
    for frame_type, file_id, chunk_index, flags in [
        (FRAME_DATA, 1, 0, FLAG_NONE),
        (FRAME_DATA, 42, 1234567890123, FLAG_FINAL),
        (FRAME_CONTROL, 0, 7, FLAG_NONE),
    ]:
        raw = pack_header(frame_type, file_id, chunk_index, flags)
        assert len(raw) == HEADER_SIZE
        hdr = unpack_header(raw)
        assert hdr == FrameHeader(frame_type, file_id, chunk_index, flags)
        assert hdr.is_final is bool(flags & FLAG_FINAL)


def test_exact_big_endian_layout():
    raw = pack_header(FRAME_DATA, 0x01020304, 0x05060708090A0B0C, FLAG_FINAL)
    assert raw.hex() == "010102030405060708090a0b0c01"


@pytest.mark.parametrize("bad_type", [0x00, 0x03, 0x99, -1, True])
def test_pack_rejects_invalid_frame_type(bad_type):
    with pytest.raises(FramingError):
        pack_header(bad_type, 1, 0, FLAG_NONE)


@pytest.mark.parametrize("bad_flags", [0x02, 0x03, 0xFF, -1, True])
def test_pack_rejects_unknown_flags(bad_flags):
    with pytest.raises(FramingError):
        pack_header(FRAME_DATA, 1, 0, bad_flags)


@pytest.mark.parametrize("bad_file_id", [-1, 0x100000000, True])
def test_pack_rejects_file_id_out_of_range(bad_file_id):
    with pytest.raises(FramingError):
        pack_header(FRAME_DATA, bad_file_id, 0, FLAG_NONE)


@pytest.mark.parametrize("bad_chunk_index", [-1, 0x10000000000000000, True])
def test_pack_rejects_chunk_index_out_of_range(bad_chunk_index):
    with pytest.raises(FramingError):
        pack_header(FRAME_DATA, 1, bad_chunk_index, FLAG_NONE)


def test_unpack_rejects_truncated_header():
    with pytest.raises(FramingError):
        unpack_header(b"\x01" * (HEADER_SIZE - 1))


def test_unpack_rejects_invalid_type_and_flags():
    bad_type = bytes([0x99]) + b"\x00" * 13
    with pytest.raises(FramingError):
        unpack_header(bad_type)

    bad_flags = pack_header(FRAME_DATA, 1, 0, FLAG_NONE)[:-1] + bytes([0x02])
    with pytest.raises(FramingError):
        unpack_header(bad_flags)


def test_split_frame_valid_and_truncated():
    header_bytes = pack_header(FRAME_DATA, 5, 9, FLAG_FINAL)
    ct_and_tag = b"\xaa" * GCM_TAG_SIZE
    h_bytes, hdr, body = split_frame(header_bytes + ct_and_tag)
    assert h_bytes == header_bytes
    assert hdr == FrameHeader(FRAME_DATA, 5, 9, FLAG_FINAL)
    assert body == ct_and_tag

    with pytest.raises(FramingError):
        split_frame(header_bytes + b"\xaa" * (GCM_TAG_SIZE - 1))

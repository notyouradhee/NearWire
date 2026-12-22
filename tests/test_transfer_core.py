import hashlib
import os

import pytest

from nearwire.core.transfer import (
    StreamingFileReader,
    StreamingFileWriter,
    TransferError,
    confine_path,
    get_process_rss_bytes,
    resolve_collision_path,
    sanitize_filename,
)


@pytest.mark.parametrize(
    "valid_name",
    [
        "photo.jpg",
        "archive.tar.gz",
        "my report (final).pdf",
        "résumé-2026.docx",
        "notes_日本語.txt",
    ],
)
def test_sanitize_filename_accepts_valid(valid_name):
    assert sanitize_filename(valid_name) == valid_name


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        ".",
        "..",
        "../secret.txt",
        "sub/file.txt",
        "sub\\file.txt",
        "bad\x00name.txt",
        "bad\nname.txt",
        "bad\x7fname.txt",
        "CON.txt",
        "nul",
        "COM1.log",
        "trailing.",
        "trailing ",
        "temp.part",
        "a" * 256,
    ],
)
def test_sanitize_filename_rejects_invalid(bad_name):
    with pytest.raises(ValueError):
        sanitize_filename(bad_name)


def test_confine_path_and_collision_auto_rename(tmp_path):
    first = resolve_collision_path(tmp_path, "notes.txt")
    assert first.name == "notes.txt"
    first.write_bytes(b"v1")

    second = resolve_collision_path(tmp_path, "notes.txt")
    assert second.name == "notes (1).txt"
    second.write_bytes(b"v2")

    third = resolve_collision_path(tmp_path, "notes.txt")
    assert third.name == "notes (2).txt"
    third.write_bytes(b"v3")

    assert first.read_bytes() == b"v1"
    assert second.read_bytes() == b"v2"
    assert third.read_bytes() == b"v3"

    with pytest.raises(ValueError):
        confine_path(tmp_path, "../escape.txt")


def test_streaming_writer_part_lifecycle_and_hash_verification(tmp_path):
    payload = os.urandom(150_000)
    expected_hash = hashlib.sha256(payload).hexdigest()
    chunk_size = 65536
    chunks = [payload[i : i + chunk_size] for i in range(0, len(payload), chunk_size)]

    writer = StreamingFileWriter(
        dest_dir=tmp_path,
        file_id=1,
        filename="sample.bin",
        declared_size=len(payload),
        total_chunks=len(chunks),
    )
    assert writer.part_path.exists()
    assert writer.part_path.name.endswith(".part")
    assert not (tmp_path / "sample.bin").exists()

    for idx, chunk in enumerate(chunks):
        writer.write_chunk(idx, chunk, is_final=(idx == len(chunks) - 1))

    # Still hidden as .part until finalize() verifies SHA-256
    assert writer.part_path.exists()
    final_path, actual_hash = writer.finalize(reported_sha256=expected_hash)
    assert actual_hash == expected_hash
    assert final_path == tmp_path / "sample.bin"
    assert not writer.part_path.exists()
    assert final_path.read_bytes() == payload


def test_streaming_writer_hash_mismatch_and_missing_hash_delete_part(tmp_path):
    payload = b"hello world" * 10
    bad_hash = "0" * 64

    w1 = StreamingFileWriter(tmp_path, 1, "bad.bin", len(payload), 1)
    w1.write_chunk(0, payload, is_final=True)
    with pytest.raises(TransferError) as exc1:
        w1.finalize(reported_sha256=bad_hash)
    assert exc1.value.code == "HASH_MISMATCH"
    assert not w1.part_path.exists()
    assert not (tmp_path / "bad.bin").exists()

    w2 = StreamingFileWriter(tmp_path, 2, "missing_hash.bin", len(payload), 1)
    w2.write_chunk(0, payload, is_final=True)
    with pytest.raises(TransferError) as exc2:
        w2.finalize(reported_sha256="", require_sha256=True)
    assert exc2.value.code == "HASH_MISMATCH"
    assert not w2.part_path.exists()

    # Pre-declared manifest hash also validated
    w3 = StreamingFileWriter(
        tmp_path,
        3,
        "manifest_hash.bin",
        len(payload),
        1,
        expected_sha256=hashlib.sha256(payload).hexdigest(),
    )
    w3.write_chunk(0, payload, is_final=True)
    path3, digest3 = w3.finalize(reported_sha256="")
    assert path3.exists()
    assert digest3 == hashlib.sha256(payload).hexdigest()


def test_streaming_writer_size_exceeded_and_truncation_delete_part(tmp_path):
    w1 = StreamingFileWriter(tmp_path, 1, "big.bin", 10, 1)
    with pytest.raises(TransferError) as exc1:
        w1.write_chunk(0, b"x" * 11, is_final=True)
    assert exc1.value.code == "SIZE_EXCEEDED"
    assert not w1.part_path.exists()

    w2 = StreamingFileWriter(tmp_path, 2, "trunc.bin", 20, 2)
    w2.write_chunk(0, b"x" * 10, is_final=False)
    with pytest.raises(TransferError) as exc2:
        w2.finalize(reported_sha256=hashlib.sha256(b"x" * 10).hexdigest())
    assert exc2.value.code == "TRUNCATION_DETECTED"
    assert not w2.part_path.exists()


def test_streaming_reader_multi_chunk_and_empty(tmp_path):
    payload = os.urandom(140_000)
    f1 = tmp_path / "data.bin"
    f1.write_bytes(payload)
    reader = StreamingFileReader(f1, chunk_size=65536)
    got = bytearray()
    finals = []
    for idx, chunk, is_final in reader.iter_chunks():
        got.extend(chunk)
        finals.append((idx, is_final))
    assert bytes(got) == payload
    assert finals == [(0, False), (1, False), (2, True)]
    assert reader.hexdigest() == hashlib.sha256(payload).hexdigest()

    f_empty = tmp_path / "empty.bin"
    f_empty.write_bytes(b"")
    empty_reader = StreamingFileReader(f_empty)
    items = list(empty_reader.iter_chunks())
    assert items == [(0, b"", True)]
    assert empty_reader.hexdigest() == hashlib.sha256(b"").hexdigest()


def test_get_process_rss_bytes_positive():
    current, peak = get_process_rss_bytes()
    assert current > 0
    assert peak >= current

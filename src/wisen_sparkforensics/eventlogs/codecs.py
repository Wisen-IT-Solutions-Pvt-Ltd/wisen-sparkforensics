"""Streaming decompression of Spark event-log codecs.

* ``zstd`` - standard zstd frames (zstd-jni), Spark 4 default. Uses :mod:`compression.zstd`
  (Python 3.14+) or the ``zstandard`` package.
* ``lz4`` - lz4-java ``LZ4BlockOutputStream`` framing (``"LZ4Block"`` headers), Spark 3.x
  default codec. Needs the optional ``cramjam`` package (``[eventlogs]`` extra).
* ``snappy`` - snappy-java ``SnappyOutputStream`` framing. Needs ``cramjam``.
* ``gzip`` - files gzipped after the fact (``.gz``).
* ``lzf`` - not supported (no maintained pure decoder); decompress with Spark first.

Every decoder yields bounded chunks, so memory use does not depend on file size.
"""

from __future__ import annotations

import struct
import zlib
from collections.abc import Iterator
from typing import IO, Any

from ..exceptions import EventLogError, OptionalDependencyError

CHUNK = 1024 * 1024
LZ4_MAGIC = b"LZ4Block"
LZ4_HEADER = len(LZ4_MAGIC) + 1 + 4 + 4 + 4
LZ4_METHOD_RAW = 0x10
LZ4_METHOD_LZ4 = 0x20
SNAPPY_MAGIC = b"\x82SNAPPY\x00"

CODEC_EXTENSIONS = {
    ".zstd": "zstd",
    ".zst": "zstd",
    ".lz4": "lz4",
    ".snappy": "snappy",
    ".lzf": "lzf",
    ".gz": "gzip",
}


def codec_for(name: str) -> str | None:
    lower = name.lower()
    if lower.endswith(".inprogress"):
        lower = lower[: -len(".inprogress")]
    for ext, codec in CODEC_EXTENSIONS.items():
        if lower.endswith(ext):
            return codec
    return None


def _read_exact(fh: IO[bytes], n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        part = fh.read(n - len(buf))
        if not part:
            break
        buf += part
    return buf


def _cramjam() -> Any:
    try:
        import cramjam
    except ImportError as exc:
        raise OptionalDependencyError("Reading lz4/snappy-compressed event logs", "eventlogs", "cramjam") from exc
    return cramjam


def iter_plain(fh: IO[bytes]) -> Iterator[bytes]:
    while chunk := fh.read(CHUNK):
        yield chunk


def iter_gzip(fh: IO[bytes]) -> Iterator[bytes]:
    """Incremental gzip decoding with bounded output per step (at most CHUNK bytes at a time).

    A truncated (in-progress) file yields everything decodable; concatenated members are followed.
    Bounding each step keeps memory independent of the compression ratio (no decompression bombs).
    """
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        while True:
            data = fh.read(CHUNK)
            if not data:
                break
            while data:
                out = d.decompress(data, CHUNK)
                if out:
                    yield out
                data = d.unconsumed_tail
                if d.eof:
                    rest = d.unused_data
                    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    data = rest + data if rest else data
        tail = d.flush()
        if tail:
            yield tail
    except zlib.error as exc:
        raise EventLogError(f"corrupt gzip stream: {exc}") from exc


def iter_zstd(fh: IO[bytes]) -> Iterator[bytes]:
    try:
        from compression import zstd as std_zstd  # Python 3.14+

        reader: Any = std_zstd.ZstdFile(fh)
    except ImportError:
        try:
            import zstandard
        except ImportError as exc:  # pragma: no cover - zstandard is a core dependency below 3.14
            raise OptionalDependencyError("Reading zstd event logs", None, "zstandard") from exc
        reader = zstandard.ZstdDecompressor().stream_reader(fh, read_across_frames=True)
    with reader:
        while True:
            try:
                chunk = reader.read(CHUNK)
            except Exception as exc:
                if "truncat" in str(exc).lower() or "incomplete" in str(exc).lower() or "end of" in str(exc).lower():
                    return
                raise EventLogError(f"corrupt zstd stream: {exc}") from exc
            if not chunk:
                return
            yield chunk


def iter_lz4_block_stream(fh: IO[bytes]) -> Iterator[bytes]:
    """Decode lz4-java ``LZ4BlockOutputStream`` (the framing Spark's lz4 codec writes)."""
    cj = _cramjam()
    while True:
        header = _read_exact(fh, LZ4_HEADER)
        if not header:
            return
        if len(header) < LZ4_HEADER:
            return  # truncated final block of an in-progress log
        if header[: len(LZ4_MAGIC)] != LZ4_MAGIC:
            raise EventLogError("not an lz4-java block stream (missing LZ4Block magic)")
        token = header[len(LZ4_MAGIC)]
        method = token & 0xF0
        compressed_len, decompressed_len, _checksum = struct.unpack_from("<iii", header, len(LZ4_MAGIC) + 1)
        if compressed_len < 0 or decompressed_len < 0 or decompressed_len > 1 << 26:
            raise EventLogError("corrupt lz4 block header")
        if decompressed_len == 0:
            if method == LZ4_METHOD_RAW and compressed_len == 0:
                continue  # end mark of one stream; Spark may concatenate several
            continue
        payload = _read_exact(fh, compressed_len)
        if len(payload) < compressed_len:
            return
        if method == LZ4_METHOD_RAW:
            yield payload
        elif method == LZ4_METHOD_LZ4:
            yield bytes(cj.lz4.decompress_block(payload, output_len=decompressed_len))
        else:
            raise EventLogError(f"unsupported lz4 block method 0x{method:02x}")


def iter_snappy_stream(fh: IO[bytes]) -> Iterator[bytes]:
    """Decode snappy-java ``SnappyOutputStream`` framing."""
    cj = _cramjam()
    header = _read_exact(fh, 16)
    if header[:8] != SNAPPY_MAGIC:
        raise EventLogError("not a snappy-java stream (missing SNAPPY magic)")
    while True:
        size_bytes = _read_exact(fh, 4)
        if len(size_bytes) < 4:
            return
        if size_bytes == SNAPPY_MAGIC[:4]:  # header of a concatenated stream: magic + version + compat
            if _read_exact(fh, 12)[:4] != SNAPPY_MAGIC[4:]:
                raise EventLogError("corrupt concatenated snappy-java stream header")
            continue
        (size,) = struct.unpack(">i", size_bytes)
        if size < 0 or size > 1 << 28:
            raise EventLogError("corrupt snappy chunk length")
        chunk = _read_exact(fh, size)
        if len(chunk) < size:
            return
        yield bytes(cj.snappy.decompress_raw(chunk))


def decoder(codec: str | None) -> Any:
    if codec is None:
        return iter_plain
    return {
        "zstd": iter_zstd,
        "lz4": iter_lz4_block_stream,
        "snappy": iter_snappy_stream,
        "gzip": iter_gzip,
    }.get(codec) or _unsupported(codec)


def _unsupported(codec: str) -> Any:
    def fail(_fh: IO[bytes]) -> Iterator[bytes]:
        raise EventLogError(f"event-log codec {codec!r} is not supported; decompress the log first")

    return fail


# ---------------------------------------------------------------------- encoders (tests/fixtures)
def encode_lz4_block_stream(data: bytes, block_size: int = 64 * 1024) -> bytes:
    """lz4-java compatible framing; used to re-encode sanitized fixtures."""
    cj = _cramjam()
    out = bytearray()
    level = max(0, (block_size.bit_length() - 1) - 10)
    for i in range(0, len(data), block_size):
        block = data[i : i + block_size]
        comp = bytes(cj.lz4.compress_block(block, store_size=False))
        method, payload = (LZ4_METHOD_LZ4, comp) if len(comp) < len(block) else (LZ4_METHOD_RAW, block)
        out += LZ4_MAGIC + bytes([method | level]) + struct.pack("<iii", len(payload), len(block), 0) + payload
    out += LZ4_MAGIC + bytes([LZ4_METHOD_RAW | level]) + struct.pack("<iii", 0, 0, 0)
    return bytes(out)


def encode_snappy_stream(data: bytes, block_size: int = 32 * 1024) -> bytes:
    cj = _cramjam()
    out = bytearray(SNAPPY_MAGIC + struct.pack(">ii", 1, 1))
    for i in range(0, len(data), block_size):
        comp = bytes(cj.snappy.compress_raw(data[i : i + block_size]))
        out += struct.pack(">i", len(comp)) + comp
    return bytes(out)

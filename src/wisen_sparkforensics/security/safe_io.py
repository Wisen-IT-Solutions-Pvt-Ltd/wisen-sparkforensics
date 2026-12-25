"""Safe reading of untrusted inputs: size limits, safe YAML, bounded JSON, safe archives.

Every evidence source is treated as untrusted. Nothing read here is executed, evaluated or
unpickled. Archive extraction rejects absolute paths, ``..`` components, links, too many
members, too much uncompressed data and suspicious compression ratios.
"""

from __future__ import annotations

import gzip
import io
import json
import zipfile
from collections.abc import Iterator
from pathlib import Path, PurePosixPath
from typing import IO, Any

import yaml

from ..exceptions import ConfigurationError, EvidenceSourceError, InputTooLargeError, UnsafeInputError

DEFAULT_MAX_TEXT = 512 * 1024 * 1024


def read_bytes_limited(path: Path, limit: int = DEFAULT_MAX_TEXT) -> bytes:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise EvidenceSourceError(f"cannot read {path}: {exc}") from exc
    if size > limit:
        raise InputTooLargeError(f"{path} is {size} bytes, over the {limit}-byte limit")
    with path.open("rb") as fh:
        return fh.read(limit + 1)[:limit]


def read_text_limited(path: Path, limit: int = DEFAULT_MAX_TEXT) -> str:
    data = read_bytes_limited(path, limit)
    if path.suffix == ".gz":
        data = gunzip_limited(data, limit)
    return data.decode("utf-8", errors="replace")


def gunzip_limited(data: bytes, limit: int) -> bytes:
    out = bytearray()
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        while chunk := gz.read(1024 * 1024):
            out += chunk
            if len(out) > limit:
                raise InputTooLargeError(f"decompressed data exceeds {limit} bytes")
    return bytes(out)


def open_text_stream(path: Path) -> IO[str]:
    """Open a (possibly gzipped) text log for streaming reads."""
    try:
        if path.suffix == ".gz":
            return io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace")
        return path.open("r", encoding="utf-8", errors="replace")
    except OSError as exc:
        raise EvidenceSourceError(f"cannot open {path}: {exc}") from exc


class _SafeLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate keys and limits alias expansion."""


def _construct_mapping(loader: _SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)  # type: ignore[no-untyped-call]
        if key in mapping:
            raise ConfigurationError(f"duplicate key {key!r} at line {key_node.start_mark.line + 1}")
        mapping[key] = loader.construct_object(value_node, deep=deep)  # type: ignore[no-untyped-call]
    return mapping


_SafeLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def safe_load_yaml_text(text: str, *, max_aliases: int = 100) -> Any:
    if "*" in text and "&" in text:
        # count aliases before the parser expands them ("billion laughs"); scanning is linear in the text
        try:
            aliases = sum(1 for tok in yaml.scan(text, Loader=yaml.SafeLoader) if isinstance(tok, yaml.AliasToken))
        except yaml.YAMLError as exc:
            raise ConfigurationError(f"invalid YAML: {exc}") from exc
        if aliases > max_aliases:
            raise UnsafeInputError(f"YAML document uses {aliases} aliases (limit {max_aliases})")
    try:
        # _SafeLoader subclasses yaml.SafeLoader (adds duplicate-key checks): no arbitrary objects
        return yaml.load(text, Loader=_SafeLoader)  # noqa: S506  # nosec B506
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"invalid YAML: {exc}") from exc


def safe_load_yaml(path: Path, limit: int = 16 * 1024 * 1024) -> Any:
    return safe_load_yaml_text(read_text_limited(path, limit))


def load_json_limited(path: Path, limit: int = DEFAULT_MAX_TEXT) -> Any:
    text = read_text_limited(path, limit)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise EvidenceSourceError(f"{path}: invalid JSON: {exc}") from exc


def iter_json_records(path: Path, limit: int = DEFAULT_MAX_TEXT) -> Iterator[Any]:
    """Records from a JSON array, a single JSON object or JSON Lines, streaming when possible."""
    with path.open("rb") as raw:
        head = raw.read(1)
        while head and head in b" \t\r\n":
            head = raw.read(1)
    if path.suffix == ".gz":
        text = read_text_limited(path, limit)
        yield from _records_from_text(text)
        return
    if head == b"[":
        import ijson

        with path.open("rb") as fh:
            yield from ijson.items(fh, "item", use_float=True)
        return
    total = 0
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        first = fh.readline()
        rest_is_lines = True
        try:
            yield json.loads(first)
        except json.JSONDecodeError:
            rest_is_lines = False
        if not rest_is_lines:
            text = first + fh.read(limit)
            yield from _records_from_text(text)
            return
        for line in fh:
            total += len(line)
            if total > limit:
                raise InputTooLargeError(f"{path} exceeds {limit} bytes")
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue


def _records_from_text(text: str) -> Iterator[Any]:
    text = text.strip()
    if not text:
        return
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        for line in text.splitlines():
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
        return
    if isinstance(doc, list):
        yield from doc
    else:
        yield doc


# ---------------------------------------------------------------------- archives
def check_member_name(name: str) -> PurePosixPath:
    if "\\" in name or name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        raise UnsafeInputError(f"archive member {name!r} has an absolute or non-portable path")
    p = PurePosixPath(name)
    if any(part in ("..", "") for part in p.parts) or p.is_absolute():
        raise UnsafeInputError(f"archive member {name!r} escapes the archive root")
    return p


class SafeZipReader:
    """Reads members of an untrusted zip archive under size and ratio limits."""

    def __init__(
        self,
        path: Path,
        *,
        max_total_bytes: int,
        max_members: int,
        max_ratio: float,
        max_member_bytes: int | None = None,
    ) -> None:
        self.path = path
        try:
            self.zf = zipfile.ZipFile(path)
        except (zipfile.BadZipFile, OSError) as exc:
            raise EvidenceSourceError(f"{path} is not a readable bundle archive: {exc}") from exc
        infos = self.zf.infolist()
        if len(infos) > max_members:
            raise UnsafeInputError(f"{path}: {len(infos)} members exceed the limit of {max_members}")
        total = 0
        self.members: dict[str, zipfile.ZipInfo] = {}
        for info in infos:
            if info.is_dir():
                continue
            check_member_name(info.filename)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise UnsafeInputError(f"{path}: member {info.filename!r} is a symbolic link")
            if info.flag_bits & 0x1:
                raise UnsafeInputError(f"{path}: member {info.filename!r} is encrypted")
            total += info.file_size
            if total > max_total_bytes:
                raise UnsafeInputError(f"{path}: uncompressed size exceeds {max_total_bytes} bytes")
            if info.compress_size and info.file_size / max(1, info.compress_size) > max_ratio:
                raise UnsafeInputError(
                    f"{path}: member {info.filename!r} has compression ratio "
                    f"{info.file_size / info.compress_size:.0f}, above {max_ratio:.0f} (possible zip bomb)"
                )
            self.members[info.filename] = info
        self.max_member_bytes = max_member_bytes or max_total_bytes

    def names(self) -> list[str]:
        return sorted(self.members)

    def read(self, name: str) -> bytes:
        info = self.members.get(name)
        if info is None:
            raise EvidenceSourceError(f"{self.path}: no member {name!r}")
        out = bytearray()
        with self.zf.open(info) as fh:
            while chunk := fh.read(1024 * 1024):
                out += chunk
                if len(out) > min(info.file_size, self.max_member_bytes):
                    raise UnsafeInputError(f"{self.path}: member {name!r} is larger than declared")
        return bytes(out)

    def close(self) -> None:
        self.zf.close()

    def __enter__(self) -> SafeZipReader:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def safe_extract(reader: SafeZipReader, target: Path) -> list[Path]:
    """Extract every member below ``target`` (which must be empty or absent)."""
    target = target.resolve()
    if target.exists() and any(target.iterdir()):
        raise UnsafeInputError(f"extraction target {target} is not empty")
    target.mkdir(parents=True, exist_ok=True)
    written = []
    for name in reader.names():
        rel = check_member_name(name)
        dest = (target / Path(*rel.parts)).resolve()
        if target not in dest.parents:
            raise UnsafeInputError(f"member {name!r} resolves outside {target}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(reader.read(name))
        written.append(dest)
    return written

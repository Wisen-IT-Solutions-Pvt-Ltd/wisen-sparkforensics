"""Remove machine-specific details from recorded fixtures before they are committed.

Real event logs and REST snapshots record the user name, host name, IP addresses, the JDK and
Python install paths, the working directory and temporary directories. This module replaces them
with neutral placeholders:

=====================  ======================
user name              ``sparkuser``
host name              ``driver-host``
private IPv4 address   ``10.0.0.1``
home directory         ``/home/sparkuser``
temporary directory    ``/tmp``
working directory      ``/work``
JDK / Python install   ``/opt/java``, ``/opt/python``
=====================  ======================

The values to replace are read from the fixtures themselves (``user.name``, ``user.home``,
``user.dir``, ``java.home``, ``java.io.tmpdir``, ``spark.driver.host``) and from the machine
running the script, so nothing personal is written into this file. Paths are matched in every
form Spark writes them (backslashes, forward slashes, ``file:`` URIs, URL-encoded). Only lines
that change are re-serialized; everything else stays byte-for-byte as Spark wrote it.

    python tests/fixtures/sanitize.py            # rewrite the fixtures in place
    python tests/fixtures/sanitize.py --check    # exit 1 if a fixture still contains local details
    python tests/fixtures/sanitize.py --check --machine   # also look for this machine's user and host names
"""

from __future__ import annotations

import getpass
import gzip
import json
import os
import re
import socket
import sys
import tempfile
import urllib.parse
from collections.abc import Iterable
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
_PRIVATE_IP = re.compile(
    r"(?<![\w.-])(?:10\.(?!0\.0\.\d{1,3}(?![\d.]))\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})(?![\w.-])"
)
# Settings of the local Windows test shim (CONTRIBUTING.md), not Spark behaviour: dropped.
_TEST_ONLY_KEYS = (
    "spark.driver.extraClassPath",
    "spark.executor.extraClassPath",
    "spark.hadoop.fs.file.impl",
    "spark.hadoop.fs.file.impl.disable.cache",
    "spark.hadoop.fs.AbstractFileSystem.file.impl",
)
# System properties that list the machine's whole PATH (installed software): reduced.
_TEST_ONLY_JAR = "nopermfs.jar"
_PATH_LISTS = {"java.library.path": "/opt/java/bin", "sun.boot.library.path": "/opt/java/bin"}
_PROPS = {
    "user.home": "/home/sparkuser",
    "java.io.tmpdir": "/tmp",
    "user.dir": "/work",
    "java.home": "/opt/java",
}


def _variants(root: str) -> set[str]:
    root = root.rstrip("\\/")
    fwd = root.replace("\\", "/")
    quoted = urllib.parse.quote(fwd, safe="/:")
    return {root, fwd, "/" + fwd, quoted, "/" + quoted, quoted.replace("%20", "+")}


class Sanitizer:
    def __init__(self, *, roots: dict[str, str], users: Iterable[str], hosts: Iterable[str]) -> None:
        pairs: list[tuple[str, str]] = []
        for root, target in roots.items():
            if len(root.strip("\\/")) < 3:
                continue
            pairs += [(v, target) for v in _variants(root)]
        pairs.sort(key=lambda kv: len(kv[0]), reverse=True)
        self.paths = [(re.compile(re.escape(a), re.IGNORECASE), b) for a, b in pairs]
        self.words: list[tuple[re.Pattern[str], str]] = []
        for u in sorted({u for u in users if u and len(u) >= 3}, key=len, reverse=True):
            self.words.append((re.compile(rf"(?<![\w-]){re.escape(u)}(?![\w-])", re.IGNORECASE), "sparkuser"))
        for h in sorted({h for h in hosts if h and len(h) >= 3}, key=len, reverse=True):
            # "<host> It Solutions" is the organization name inside paths, not the host
            self.words.append(
                (re.compile(rf"(?<![\w-]){re.escape(h)}(?![\w-])(?!(?: |%20)It\b)", re.IGNORECASE), "driver-host")
            )

    def text(self, s: str) -> str:
        out = s
        replaced = False
        for pattern, new in self.paths:
            out, n = pattern.subn(new, out)
            replaced = replaced or n > 0
        if replaced:  # a Windows path became a placeholder: make the rest of it forward-slashed
            out = re.sub(
                r"(/(?:home/sparkuser|tmp|work|opt/java|opt/python)[^\s\"';,]*)",
                lambda m: m.group(1).replace("\\", "/"),
                out,
            )
        for pattern, new in self.words:
            out = pattern.sub(new, out)
        return _PRIVATE_IP.sub("10.0.0.1", out)

    def obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [
                self.obj(v)
                for v in value
                if not (isinstance(v, list) and v and str(v[0]).endswith(_TEST_ONLY_JAR))  # REST classpathEntries
            ]
        if isinstance(value, dict):
            return {
                (self.text(k) if isinstance(k, str) else k): self.obj(v)
                for k, v in value.items()
                if k not in _TEST_ONLY_KEYS and not str(k).endswith(_TEST_ONLY_JAR)
            }
        if isinstance(value, list):  # pragma: no cover - handled above
            return value
        return value

    def environment(self, doc: Any) -> Any:
        """Drop test-only settings and PATH listings from an environment (event or REST form)."""
        if not isinstance(doc, dict):
            return doc
        out = dict(doc)
        for key in ("Spark Properties", "System Properties", "sparkProperties", "systemProperties"):
            props = out.get(key)
            if isinstance(props, dict):
                props = {k: _PATH_LISTS.get(k, v) for k, v in props.items() if k not in _TEST_ONLY_KEYS}
                if "sun.java.command" in props:
                    props["sun.java.command"] = _strip_test_confs(str(props["sun.java.command"]))
            elif isinstance(props, list):
                props = [
                    [p[0], _PATH_LISTS.get(p[0], p[1])]
                    for p in props
                    if isinstance(p, list) and len(p) == 2 and p[0] not in _TEST_ONLY_KEYS
                ]
                props = [[k, _strip_test_confs(v) if k == "sun.java.command" else v] for k, v in props]
            else:
                continue
            out[key] = props
        return out

    def line(self, raw: bytes) -> bytes:
        stripped = raw.strip()
        if not stripped:
            return raw
        try:
            doc = json.loads(stripped)
        except ValueError:
            return self.text(raw.decode("utf-8", errors="replace")).encode("utf-8")
        if isinstance(doc, dict) and doc.get("Event") == "SparkListenerEnvironmentUpdate":
            clean = self.obj(self.environment(doc))
        else:
            clean = self.obj(doc)
        if clean == doc:
            return raw
        return json.dumps(clean, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"


def _strip_test_confs(command: str) -> str:
    for key in _TEST_ONLY_KEYS:
        command = re.sub(rf"\s*--conf\s+{re.escape(key)}=\S+", "", command)
    return command


# ---------------------------------------------------------------------- discovery
def _event_lines(path: Path) -> Iterable[bytes]:
    data = path.read_bytes()
    yield from (gzip.decompress(data) if path.suffix == ".gz" else data).splitlines(keepends=True)


def _rest_docs() -> Iterable[tuple[Path, Any]]:
    for f in sorted((HERE / "rest").rglob("*.json")):
        yield f, json.loads(f.read_text(encoding="utf-8"))


def _decoded_codec_files() -> Iterable[tuple[Path, bytes]]:
    sys.path.insert(0, str(HERE.parents[1] / "src"))
    import io

    from wisen_sparkforensics.eventlogs import codecs

    for f in sorted((HERE / "eventlogs").rglob("*")):
        if f.is_file() and f.suffix in (".lz4", ".snappy", ".zstd"):
            dec = {".lz4": codecs.iter_lz4_block_stream, ".snappy": codecs.iter_snappy_stream}.get(
                f.suffix, codecs.iter_zstd
            )
            yield f, b"".join(dec(io.BytesIO(f.read_bytes())))


def _gz_and_text() -> list[Path]:
    out = sorted((HERE / "eventlogs").rglob("*.gz"))
    out += sorted(p for p in (HERE / "synthetic").rglob("*") if p.is_file())
    return out


def build() -> Sanitizer:
    roots: dict[str, str] = {}
    users = {getpass.getuser()}
    hosts = {socket.gethostname()}

    def learn(doc: Any) -> None:
        if not isinstance(doc, dict):
            return
        for key in ("System Properties", "Spark Properties"):
            props = doc.get(key)
            if isinstance(props, dict):
                pairs = props.items()
            elif isinstance(props, list):  # REST: [[key, value], ...]
                pairs = [tuple(p) for p in props if isinstance(p, list) and len(p) == 2]
            else:
                continue
            for k, v in pairs:
                if k in _PROPS and isinstance(v, str):
                    roots[v] = _PROPS[k]
                elif k == "user.name" and isinstance(v, str):
                    users.add(v)
                elif k == "spark.driver.host" and isinstance(v, str) and not _PRIVATE_IP.fullmatch(v):
                    hosts.add(v)
        for key in ("systemProperties", "sparkProperties"):
            learn({"System Properties": doc.get(key)} if key in doc else None)

    for f in _gz_and_text():
        for raw in _event_lines(f):
            if b"EnvironmentUpdate" in raw:
                learn(json.loads(raw))
    for _, doc in _rest_docs():
        learn(doc)
    roots.setdefault(str(Path.home()), "/home/sparkuser")
    roots.setdefault(tempfile.gettempdir(), "/tmp")
    roots[str(HERE.parents[1])] = "/work"
    roots[sys.prefix] = "/opt/python"
    roots[sys.base_prefix] = "/opt/python"
    if os.environ.get("JAVA_HOME"):
        roots[os.environ["JAVA_HOME"]] = "/opt/java"
    return Sanitizer(roots=roots, users=users, hosts=hosts)


# ---------------------------------------------------------------------- leak check
LEAK_PATTERNS = [
    re.compile(r"[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)", re.IGNORECASE),
    re.compile(r"(?<![\w])/Users/(?!sparkuser\b)\w+"),
    re.compile(r"OneDrive", re.IGNORECASE),
    re.compile(r"AppData(?:\\\\|\\|/)Local", re.IGNORECASE),
    _PRIVATE_IP,
]


def leaks(text: str, extra: Iterable[re.Pattern[str]] = ()) -> list[str]:
    return sorted({m.group(0) for p in [*LEAK_PATTERNS, *extra] for m in p.finditer(text)})


def scan(extra: Iterable[re.Pattern[str]] = ()) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for f in _gz_and_text():
        hits = leaks(b"".join(_event_lines(f)).decode("utf-8", errors="replace"), extra)
        if hits:
            found[str(f.relative_to(HERE))] = hits[:5]
    for f, data in _decoded_codec_files():
        hits = leaks(data.decode("utf-8", errors="replace"), extra)
        if hits:
            found[str(f.relative_to(HERE))] = hits[:5]
    for f, doc in _rest_docs():
        hits = leaks(json.dumps(doc), extra)
        if hits:
            found[str(f.relative_to(HERE))] = hits[:5]
    return found


def main() -> int:
    s = build()
    # This machine's user and host names are checked only with --machine: on CI runners they are
    # common words (the GitHub runner user is "runner") that legitimately appear in Spark logs.
    machine = [re.compile(rf"(?<![\w-]){re.escape(w)}(?![\w-])") for w in s_words(s)] if "--machine" in sys.argv else []
    if "--check" in sys.argv:
        found = scan(machine)
        for name, hits in found.items():
            print(f"{name}: {hits}")
        return 1 if found else 0
    changed = 0
    for f in _gz_and_text():
        lines = list(_event_lines(f))
        clean = [s.line(x) for x in lines]
        if clean != lines:
            data = b"".join(clean)
            f.write_bytes(gzip.compress(data, mtime=0) if f.suffix == ".gz" else data)
            changed += 1
    for f, doc in _rest_docs():
        clean = s.obj(s.environment(doc) if f.name == "environment.json" else doc)
        if clean != doc:
            f.write_text(json.dumps(clean, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
            changed += 1
    print(f"sanitized {changed} file(s)")
    found = scan(machine)
    for name, hits in found.items():
        print(f"still present in {name}: {hits}")
    return 1 if found else 0


def s_words(s: Sanitizer) -> list[str]:
    """The literal user and host names this machine would leak (for --check)."""
    return [w for w in {getpass.getuser(), socket.gethostname()} if len(w) >= 3]


if __name__ == "__main__":
    raise SystemExit(main())

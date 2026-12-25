"""Classpath entries: jar names and where each jar came from.

Spark lists classpath entries as ``(path, source)`` pairs, where the source is ``System Classpath``
or ``Added By User``. A jar in the same directory as ``spark-core_*.jar`` ships with the Spark
distribution itself; several versions of one artifact there were put together by the Spark
release (for example jline 2 and 3), so they are not a user-introduced conflict.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import PurePosixPath

DISTRIBUTION = "spark-distribution"
USER = "user"
SYSTEM = "system"
_RANK = {USER: 0, SYSTEM: 1, DISTRIBUTION: 2}


def jar_origins(entries: Iterable[tuple[str, str]], *, limit: int = 5000) -> dict[str, str]:
    """Map jar file name to its origin (user, system or spark-distribution), bounded to ``limit`` jars."""
    jars: list[tuple[str, str, str]] = []
    spark_dirs: set[str] = set()
    for path, source in entries:
        p = PurePosixPath(str(path).replace("\\", "/"))
        if not p.name.endswith(".jar"):
            continue
        jars.append((p.name, str(p.parent), str(source)))
        if p.name.startswith("spark-core_"):
            spark_dirs.add(str(p.parent))
    out: dict[str, str] = {}
    for name, parent, source in jars:
        if "added by user" in source.lower() or parent.startswith("spark:"):
            origin = USER
        elif parent in spark_dirs:
            origin = DISTRIBUTION
        else:
            origin = SYSTEM
        prev = out.get(name)
        if prev is None and len(out) >= limit:
            continue
        if prev is None or _RANK[origin] < _RANK[prev]:
            out[name] = origin
    return out

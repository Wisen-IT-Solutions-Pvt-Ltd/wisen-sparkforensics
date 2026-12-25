"""Dependency and environment diagnostics: jar conflicts, Scala/Java/Python compatibility, drift.

This module only reads. It never installs, upgrades or removes packages. Capturing an
executor-side environment runs a small Spark job and therefore needs instrumented mode and an
explicit ``authorized=True``.
"""

from __future__ import annotations

import hashlib
import platform
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ..exceptions import AuthorizationRequiredError
from ..models.execution import ExecutionModel

# Greedy artifact: "hive-shims-0.23-2.3.10.jar" is artifact hive-shims-0.23, version 2.3.10, and
# "log4j-1.2-api-2.24.3.jar" is log4j-1.2-api 2.24.3. Qualifiers start with a letter (".Final", "-jre").
_JAR = re.compile(r"^(?P<artifact>[A-Za-z][\w.-]*)-(?P<version>\d+(?:\.\d+)+(?:[-.][A-Za-z]\w*)*)\.jar$")
# Platform classifiers of native-library jars (one jar per OS/CPU, same version): not a conflict.
_CLASSIFIER = re.compile(
    r"[-.](?:linux|osx|windows|macos|darwin|freebsd|aix)(?:[-_.][A-Za-z0-9_]+)*$|[-.](?:x86_64|aarch_64|riscv64|ppcle_64|s390_64)$",
    re.IGNORECASE,
)
_SCALA_SUFFIX = re.compile(r"_(?P<scala>2\.1[0-3]|3)(?:-|$)")

#: Supported runtimes per Spark minor version, from the Spark and PySpark installation docs.
SUPPORT_MATRIX: dict[tuple[int, int], dict[str, Any]] = {
    (3, 4): {
        "java": {8, 11, 17},
        "scala": {"2.12", "2.13"},
        "python_min": (3, 7),
        "pandas_min": "1.0.5",
        "pyarrow_min": "1.0.0",
    },
    (3, 5): {
        "java": {8, 11, 17},
        "scala": {"2.12", "2.13"},
        "python_min": (3, 8),
        "pandas_min": "1.0.5",
        "pyarrow_min": "4.0.0",
    },
    (4, 0): {"java": {17, 21}, "scala": {"2.13"}, "python_min": (3, 9), "pandas_min": "2.0.0", "pyarrow_min": "11.0.0"},
    (4, 1): {"java": {17, 21}, "scala": {"2.13"}, "python_min": (3, 9), "pandas_min": "2.0.0", "pyarrow_min": "11.0.0"},
}


def spark_minor(version: str | None) -> tuple[int, int] | None:
    if not version:
        return None
    m = re.match(r"(\d+)\.(\d+)", version)
    return (int(m.group(1)), int(m.group(2))) if m else None


def java_major(version: str | None) -> int | None:
    if not version:
        return None
    m = re.match(r"(?:1\.)?(\d+)", version.strip())
    return int(m.group(1)) if m else None


def support_for(spark_version: str | None) -> dict[str, Any] | None:
    mv = spark_minor(spark_version)
    if mv is None:
        return None
    if mv in SUPPORT_MATRIX:
        return SUPPORT_MATRIX[mv]
    if mv[0] == 4:
        return SUPPORT_MATRIX[(4, 1)]
    return None


@dataclass
class JarConflict:
    artifact: str
    versions: list[str]
    jars: list[str]


@dataclass
class DependencyAnalysis:
    spark_version: str | None
    java_version: str | None
    scala_version: str | None
    jar_conflicts: list[JarConflict] = field(default_factory=list)
    scala_mismatched_jars: list[str] = field(default_factory=list)
    bundled_multi_version: list[str] = field(default_factory=list)  # artifacts the Spark release ships twice
    java_supported: bool | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "spark_version": self.spark_version,
            "java_version": self.java_version,
            "scala_version": self.scala_version,
            "java_supported": self.java_supported,
            "jar_conflicts": [c.__dict__ for c in self.jar_conflicts[:50]],
            "scala_mismatched_jars": self.scala_mismatched_jars[:50],
            "bundled_multi_version": self.bundled_multi_version[:50],
        }


def analyze_dependencies(model: ExecutionModel) -> DependencyAnalysis:
    env = model.environment
    scala = env.jvm.get("Scala Version") or env.system_properties.get("scala.version")
    scala_bin = None
    if scala:
        m = re.search(r"(2\.1[0-3]|3)\.", scala.replace("version ", ""))
        scala_bin = m.group(1) if m else None
    out = DependencyAnalysis(spark_version=model.app.spark_version, java_version=env.java_version, scala_version=scala)
    by_artifact: dict[str, dict[str, list[str]]] = {}
    for jar in env.classpath_jars:
        m = _JAR.match(jar)
        if not m:
            continue
        art, ver = m.group("artifact"), _CLASSIFIER.sub("", m.group("version"))
        by_artifact.setdefault(art, {}).setdefault(ver, []).append(jar)
        sm = _SCALA_SUFFIX.search(art)
        if scala_bin and sm and sm.group("scala") != scala_bin:
            out.scala_mismatched_jars.append(jar)
    origins = env.classpath_origins
    for art, versions in sorted(by_artifact.items()):
        if len(versions) < 2:
            continue
        jars = sorted(j for js in versions.values() for j in js)
        if origins and all(origins.get(j) == "spark-distribution" for j in jars):
            out.bundled_multi_version.append(art)  # shipped together by the Spark release itself
            continue
        out.jar_conflicts.append(JarConflict(art, sorted(versions), jars))
    sup = support_for(model.app.spark_version)
    jm = java_major(env.java_version)
    if sup and jm:
        out.java_supported = jm in sup["java"]
    return out


# ---------------------------------------------------------------------- environment snapshots
def capture_environment(*, include_packages: bool = True, max_packages: int = 2000) -> dict[str, Any]:
    """Fingerprint of the current (driver) Python environment. Reads metadata only."""
    snap: dict[str, Any] = {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "executable_hash": hashlib.sha256(sys.executable.encode()).hexdigest()[:12],
        "packages": {},
    }
    if include_packages:
        from importlib import metadata

        pkgs: dict[str, str] = {}
        for dist in metadata.distributions():
            name = (dist.name or "").lower()
            if name and len(pkgs) < max_packages:
                pkgs[name] = dist.version
        snap["packages"] = dict(sorted(pkgs.items()))
    snap["fingerprint"] = hashlib.sha256(
        (snap["python"] + "|" + "|".join(f"{k}={v}" for k, v in snap["packages"].items())).encode()
    ).hexdigest()[:16]
    return snap


def capture_executor_environments(
    spark: Any, *, authorized: bool = False, partitions: int = 8
) -> list[dict[str, Any]]:  # pragma: no cover - needs a cluster
    """Run a tiny job to fingerprint executor Python environments. Requires explicit authorization."""
    if not authorized:
        raise AuthorizationRequiredError(
            "capturing executor environments runs a Spark job on the cluster; pass authorized=True in instrumented mode"
        )
    if "connect" in type(spark).__module__:
        raise AuthorizationRequiredError("executor environment capture needs a classic SparkSession (RDD API)")

    def probe(_: Any) -> Any:
        import platform as p
        from importlib import metadata as md

        yield {
            "python": p.python_version(),
            "packages": {(d.name or "").lower(): d.version for d in md.distributions()},
        }

    return list(spark.sparkContext.parallelize(range(partitions), partitions).mapPartitions(probe).collect())


@dataclass
class EnvironmentDiff:
    python_changed: tuple[str, str] | None
    added: dict[str, str]
    removed: dict[str, str]
    changed: dict[str, tuple[str, str]]

    @property
    def empty(self) -> bool:
        return not (self.python_changed or self.added or self.removed or self.changed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "python_changed": self.python_changed,
            "added": self.added,
            "removed": self.removed,
            "changed": {k: list(v) for k, v in self.changed.items()},
        }


def diff_environments(baseline: dict[str, Any], candidate: dict[str, Any]) -> EnvironmentDiff:
    a, b = baseline.get("packages") or {}, candidate.get("packages") or {}
    return EnvironmentDiff(
        python_changed=(str(baseline.get("python")), str(candidate.get("python")))
        if baseline.get("python") != candidate.get("python")
        else None,
        added={k: v for k, v in b.items() if k not in a},
        removed={k: v for k, v in a.items() if k not in b},
        changed={k: (a[k], b[k]) for k in a.keys() & b.keys() if a[k] != b[k]},
    )

"""Failure signatures: reproducible incident fingerprints, matching and a built-in catalog.

An incident signature combines its root-cause hypothesis keys, failure kinds and the top
exception fingerprints. It contains no stack-trace text, data values or identifiers, so it can
be stored and shared. Similar signatures are matched by Jaccard similarity of their tokens.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..exception_intelligence.analyzer import ExceptionIndex, KindMatch, classify
from ..exception_intelligence.parser import parse_stack_trace
from ..models.common import HypothesisStatus
from ..models.findings import RootCauseHypothesis
from ..security.safe_io import safe_load_yaml

SIGNATURE_VERSION = "sig1"


@dataclass
class IncidentSignature:
    signature: str | None  # None when there is nothing to fingerprint (no cause and no exception)
    tokens: list[str]
    version: str = SIGNATURE_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {"signature": self.signature, "tokens": self.tokens, "version": self.version}


def incident_signature(
    hypotheses: Iterable[RootCauseHypothesis], exceptions: ExceptionIndex | None = None
) -> IncidentSignature:
    # Contributing factors are left out: they are incidental to the failure and would make
    # unrelated incidents look alike (and the same failure look different when one is absent).
    toks: set[str] = set()
    for h in hypotheses:
        if h.status in (HypothesisStatus.CONFIRMED, HypothesisStatus.PROBABLE, HypothesisStatus.POSSIBLE):
            toks.add(f"h:{h.key}")
    if exceptions is not None:
        for g in exceptions.sorted_groups()[:5]:
            toks.add(f"fx:{g.fingerprint}")
            for k in g.kind_ids:
                toks.add(f"k:{k}")
    ordered = sorted(toks)
    if not ordered:
        return IncidentSignature(None, [])
    digest = hashlib.sha256("|".join(ordered).encode()).hexdigest()[:16]
    return IncidentSignature(f"{SIGNATURE_VERSION}:{digest}", ordered)


def jaccard(a: Iterable[str], b: Iterable[str]) -> float:
    sa, sb = set(a), set(b)
    if not sa and not sb:
        return 1.0
    return len(sa & sb) / len(sa | sb)


@dataclass
class SignatureDefinition:
    id: str
    title: str
    kinds: list[str]  # failure kinds (any)
    hypotheses: list[str] = field(default_factory=list)
    category: str = ""
    description: str = ""
    resolution: str = ""
    references: list[str] = field(default_factory=list)
    version: str = "1"

    def matches(self, kinds: set[str], hyps: set[str]) -> float:
        """Kinds and hypotheses are alternatives: any overlap counts. Without hypotheses, kinds decide alone."""
        k = 1.0 if set(self.kinds) & kinds else 0.0
        h = 1.0 if set(self.hypotheses) & hyps else 0.0
        if not hyps or not self.hypotheses:
            return k if self.kinds else h
        if not self.kinds:
            return h
        return 0.6 * k + 0.4 * h


BUILTIN_SIGNATURES: tuple[SignatureDefinition, ...] = (
    SignatureDefinition(
        "SIG-OOM-HEAP",
        "Executor heap OOM",
        ["jvm-heap-oom", "gc-overhead"],
        ["executor-heap-oom"],
        "memory",
        "Tasks exhaust executor heap.",
        "Smaller partitions or more heap per task.",
    ),
    SignatureDefinition(
        "SIG-CONTAINER-MEM",
        "Container memory kill",
        ["container-memory-kill"],
        ["container-memory-limit"],
        "memory",
        "Process memory beyond heap exceeds the container limit.",
        "Raise memoryOverhead / pyspark memory.",
    ),
    SignatureDefinition(
        "SIG-FETCH-AFTER-LOSS",
        "Fetch failures after executor loss",
        ["fetch-failed", "executor-lost"],
        ["fetch-failure-after-loss", "executor-loss"],
        "shuffle",
        "Lost executors take shuffle output with them.",
        "Fix the loss; preserve shuffle data.",
    ),
    SignatureDefinition(
        "SIG-MAX-RESULT",
        "maxResultSize exceeded",
        ["max-result-size"],
        ["driver-result-size"],
        "driver",
        "Collect returns too much data.",
        "Write results instead of collecting.",
    ),
    SignatureDefinition(
        "SIG-PY-MODULE",
        "Missing Python module",
        ["python-module-missing"],
        ["missing-python-module"],
        "dependency",
        "Executors lack a Python package.",
        "Ship a packed environment.",
    ),
    SignatureDefinition(
        "SIG-CLASS-NF",
        "Missing JVM class",
        ["class-not-found"],
        ["missing-jvm-class"],
        "dependency",
        "A jar is missing on executors.",
        "Ship the jar with --jars/--packages.",
    ),
    SignatureDefinition(
        "SIG-NOSUCHMETHOD",
        "Library version conflict",
        ["no-such-method"],
        ["binary-incompatibility"],
        "dependency",
        "Two library versions on the classpath.",
        "Align or shade.",
    ),
    SignatureDefinition(
        "SIG-SCHEMA",
        "Schema mismatch in input files",
        ["schema-mismatch"],
        ["schema-mismatch"],
        "data-quality",
        "Files with different column types.",
        "Rewrite files or read with an explicit schema.",
    ),
    SignatureDefinition(
        "SIG-MALFORMED",
        "Malformed records (FAILFAST)",
        ["malformed-record"],
        ["malformed-records"],
        "data-quality",
        "Input records do not parse.",
        "PERMISSIVE with a corrupt-record column.",
    ),
    SignatureDefinition(
        "SIG-ANSI",
        "ANSI arithmetic/cast error",
        ["divide-by-zero", "cast-invalid-input", "arithmetic-overflow"],
        ["divide-by-zero", "invalid-cast", "numeric-overflow"],
        "data-quality",
        "ANSI mode raises on bad values.",
        "try_* functions or data fixes.",
    ),
    SignatureDefinition(
        "SIG-NOT-SERIALIZABLE",
        "Task not serializable",
        ["task-not-serializable"],
        ["task-not-serializable"],
        "serialization",
        "A closure captures a non-serializable object.",
        "Create objects inside the function.",
    ),
    SignatureDefinition(
        "SIG-PICKLE",
        "Pickling failure",
        ["pickle-failure"],
        ["pickle-failure"],
        "serialization",
        "A UDF references unpicklable state.",
        "Avoid SparkSession/clients in UDFs.",
    ),
    SignatureDefinition(
        "SIG-HEARTBEAT",
        "Executor heartbeat timeout",
        ["executor-heartbeat-timeout"],
        ["executor-heartbeat-timeout"],
        "executor",
        "Executors stop heartbeating (GC, load, network).",
        "Fix GC pressure; check hosts.",
    ),
    SignatureDefinition(
        "SIG-PREEMPT",
        "Preemption",
        [],
        ["executor-preemption"],
        "infrastructure",
        "Spot/preemptible capacity reclaimed.",
        "Decommissioning, on-demand capacity for critical stages.",
    ),
    SignatureDefinition(
        "SIG-STATE-INCOMPAT",
        "Streaming state incompatible",
        ["state-schema-incompatible"],
        ["checkpoint-incompatible"],
        "streaming",
        "Stateful query changed against an existing checkpoint.",
        "Revert or migrate deliberately.",
    ),
    SignatureDefinition(
        "SIG-KAFKA-LOSS",
        "Kafka data loss",
        ["kafka-offset-out-of-range"],
        ["kafka-data-loss"],
        "streaming",
        "Retention deleted unread data.",
        "Retention/throughput; decide on failOnDataLoss.",
    ),
    SignatureDefinition(
        "SIG-TABLE-NF",
        "Table not found",
        ["table-not-found"],
        ["table-not-found"],
        "sql",
        "Missing table/view.",
        "Check catalog and upstream creation.",
    ),
    SignatureDefinition(
        "SIG-UNRESOLVED",
        "Unresolved column",
        ["unresolved-column"],
        ["sql-unresolved-column"],
        "sql",
        "Column missing from input.",
        "Upstream schema change or typo.",
    ),
    SignatureDefinition(
        "SIG-PERMISSION",
        "Access denied",
        ["permission-denied", "cloud-forbidden"],
        ["permission-denied", "cloud-access-denied"],
        "permission",
        "The job identity lacks access.",
        "Grant access.",
    ),
    SignatureDefinition(
        "SIG-DISK-FULL",
        "Local disk full",
        ["no-space-left"],
        ["executor-disk-full"],
        "storage",
        "Shuffle/spill filled local disks.",
        "More disk or less spill.",
    ),
    SignatureDefinition(
        "SIG-THROTTLE",
        "Object store throttling",
        ["object-store-throttling"],
        ["object-store-throttling"],
        "storage",
        "Object store throttled requests.",
        "Fewer larger files; backoff.",
    ),
    SignatureDefinition(
        "SIG-PY-WORKER",
        "Python worker crash",
        ["python-worker-crash"],
        ["python-worker-crash"],
        "executor",
        "Python worker processes die.",
        "faulthandler; memory; native libs.",
    ),
    SignatureDefinition(
        "SIG-BROADCAST-TO",
        "Broadcast timeout",
        ["broadcast-timeout"],
        ["broadcast-timeout"],
        "sql",
        "Broadcast build too slow.",
        "Disable broadcast for the join.",
    ),
)


class SignatureCatalog:
    def __init__(self, definitions: Iterable[SignatureDefinition] = BUILTIN_SIGNATURES) -> None:
        self.definitions = list(definitions)

    def load_yaml(self, path: str | Path) -> int:
        doc = safe_load_yaml(Path(path)) or {}
        items = doc.get("signatures", []) if isinstance(doc, dict) else []
        n = 0
        for d in items:
            if isinstance(d, dict) and d.get("id") and d.get("title"):
                self.definitions.append(
                    SignatureDefinition(
                        id=str(d["id"]),
                        title=str(d["title"]),
                        kinds=list(d.get("kinds", [])),
                        hypotheses=list(d.get("hypotheses", [])),
                        category=str(d.get("category", "")),
                        description=str(d.get("description", "")),
                        resolution=str(d.get("resolution", "")),
                        references=list(d.get("references", [])),
                        version=str(d.get("version", "1")),
                    )
                )
                n += 1
        return n

    def match(
        self, kinds: Iterable[str], hypotheses: Iterable[str] = (), *, min_score: float = 0.5
    ) -> list[dict[str, Any]]:
        ks, hs = set(kinds), set(hypotheses)
        out = []
        for d in self.definitions:
            score = d.matches(ks, hs)
            if score >= min_score:
                out.append(
                    {
                        "id": d.id,
                        "title": d.title,
                        "score": round(score, 2),
                        "category": d.category,
                        "description": d.description,
                        "resolution": d.resolution,
                        "version": d.version,
                    }
                )
        return sorted(out, key=lambda x: -x["score"])

    def match_text(self, text: str) -> list[dict[str, Any]]:
        parsed = parse_stack_trace(text)
        kinds: list[KindMatch] = classify(parsed, text if parsed is None else "")
        return self.match([k.kind for k in kinds])

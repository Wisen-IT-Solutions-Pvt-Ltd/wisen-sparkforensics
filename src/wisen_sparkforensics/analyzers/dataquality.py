"""Data-quality failure analysis: schema comparison, data contracts, schema history, failing inputs.

Profiling a DataFrame runs Spark jobs and reads data, so :func:`validate_contract` requires deep
mode authorization and uses a bounded sample. Results are aggregate counts; raw values are never
put in reports, and example values are included only when ``include_examples=True`` (redacted).
"""

from __future__ import annotations

import itertools
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..exceptions import AuthorizationRequiredError, ConfigurationError
from ..security.redaction import DEFAULT_REDACTOR, Redactor
from ..security.safe_io import read_text_limited, safe_load_yaml

_FILE_IN_ERROR = re.compile(
    r"(?:file|path|File|Path)[:= ]+['\"]?(?P<path>(?:[a-z][\w+.-]*://|/)[^\s'\",)\]]+)|"
    r"(?P<path2>(?:s3a?|gs|abfss?|hdfs|dbfs|file)://[^\s'\",)\]]+)"
)


def normalize_schema(schema: Any) -> dict[str, str]:
    """Flatten a schema into ``{"a.b": "type"}``. Accepts a PySpark StructType, its JSON or a mapping."""
    if hasattr(schema, "jsonValue"):
        schema = schema.jsonValue()
    if isinstance(schema, str):
        schema = json.loads(schema)
    if isinstance(schema, dict) and schema.get("type") == "struct":
        out: dict[str, str] = {}
        _flatten(schema, "", out)
        return out
    if isinstance(schema, dict):
        return {str(k): str(v) for k, v in schema.items()}
    raise ConfigurationError("schema must be a StructType, its JSON, or a {column: type} mapping")


def _flatten(struct: dict[str, Any], prefix: str, out: dict[str, str]) -> None:
    for f in struct.get("fields", []):
        name = f"{prefix}{f['name']}"
        t = f.get("type")
        nullable = f.get("nullable", True)
        if isinstance(t, dict) and t.get("type") == "struct":
            out[name] = "struct"
            _flatten(t, name + ".", out)
        elif isinstance(t, dict):
            out[name] = json.dumps(t, sort_keys=True) + ("" if nullable else " not null")
        else:
            out[name] = str(t) + ("" if nullable else " not null")


@dataclass
class SchemaDiff:
    added: dict[str, str] = field(default_factory=dict)
    removed: dict[str, str] = field(default_factory=dict)
    type_changed: dict[str, tuple[str, str]] = field(default_factory=dict)
    nullability_changed: dict[str, tuple[str, str]] = field(default_factory=dict)

    @property
    def compatible(self) -> bool:
        """Additive changes only (new nullable columns)."""
        return not (self.removed or self.type_changed) and all("not null" not in t for t in self.added.values())

    @property
    def empty(self) -> bool:
        return not (self.added or self.removed or self.type_changed or self.nullability_changed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "added": self.added,
            "removed": self.removed,
            "type_changed": {k: list(v) for k, v in self.type_changed.items()},
            "nullability_changed": {k: list(v) for k, v in self.nullability_changed.items()},
            "compatible": self.compatible,
        }


_WIDENING = {
    ("int", "long"),
    ("integer", "long"),
    ("float", "double"),
    ("int", "double"),
    ("integer", "double"),
    ("short", "int"),
    ("byte", "short"),
    ("date", "timestamp"),
}


def compare_schemas(baseline: Any, candidate: Any) -> SchemaDiff:
    a, b = normalize_schema(baseline), normalize_schema(candidate)
    diff = SchemaDiff()
    for k, v in b.items():
        if k not in a:
            diff.added[k] = v
    for k, v in a.items():
        if k not in b:
            diff.removed[k] = v
            continue
        ta, tb = v.replace(" not null", ""), b[k].replace(" not null", "")
        if ta != tb:
            diff.type_changed[k] = (ta, tb)
        elif v != b[k]:
            diff.nullability_changed[k] = (v, b[k])
    return diff


def is_widening(old: str, new: str) -> bool:
    return (old, new) in _WIDENING


class SchemaHistory:
    """Append-only JSON file of schema snapshots per dataset (for historical comparison)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _load(self) -> dict[str, list[dict[str, Any]]]:
        if not self.path.exists():
            return {}
        data = json.loads(read_text_limited(self.path, 64 * 1024 * 1024))
        return data if isinstance(data, dict) else {}

    def record(self, dataset: str, schema: Any, *, label: str = "") -> dict[str, Any]:
        data = self._load()
        entry = {
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "label": label,
            "schema": normalize_schema(schema),
        }
        data.setdefault(dataset, []).append(entry)
        self.path.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
        return entry

    def history(self, dataset: str) -> list[dict[str, Any]]:
        return self._load().get(dataset, [])

    def changes(self, dataset: str) -> list[dict[str, Any]]:
        h = self.history(dataset)
        out = []
        for prev, cur in itertools.pairwise(h):
            d = compare_schemas(prev["schema"], cur["schema"])
            if not d.empty:
                out.append({"from": prev["recorded_at"], "to": cur["recorded_at"], "diff": d.to_dict()})
        return out


# ---------------------------------------------------------------------- data contracts
@dataclass
class ColumnRule:
    name: str
    type: str | None = None
    nullable: bool = True
    allowed: list[Any] | None = None
    min: float | None = None
    max: float | None = None
    unique: bool = False
    pattern: str | None = None


@dataclass
class DataContract:
    dataset: str
    columns: list[ColumnRule]
    max_null_fraction: float | None = None

    @classmethod
    def from_yaml(cls, path: str | Path) -> DataContract:
        doc = safe_load_yaml(Path(path))
        if not isinstance(doc, dict) or "columns" not in doc:
            raise ConfigurationError(f"{path}: a contract needs 'dataset' and 'columns'")
        cols = []
        for c in doc["columns"]:
            if not isinstance(c, dict) or "name" not in c:
                raise ConfigurationError(f"{path}: every column needs a name")
            cols.append(ColumnRule(**{k: v for k, v in c.items() if k in ColumnRule.__dataclass_fields__}))
        return cls(dataset=str(doc.get("dataset", "")), columns=cols, max_null_fraction=doc.get("max_null_fraction"))


@dataclass
class ContractViolation:
    column: str
    rule: str
    count: int
    sample_size: int
    detail: str = ""
    examples: list[str] = field(default_factory=list)


@dataclass
class ContractResult:
    dataset: str
    sample_size: int
    violations: list[ContractViolation]
    schema_diff: SchemaDiff | None
    sampled: bool

    @property
    def passed(self) -> bool:
        return not self.violations and (self.schema_diff is None or self.schema_diff.compatible)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataset": self.dataset,
            "sample_size": self.sample_size,
            "sampled": self.sampled,
            "passed": self.passed,
            "violations": [v.__dict__ for v in self.violations],
            "schema_diff": self.schema_diff.to_dict() if self.schema_diff else None,
        }


def validate_contract(
    df: Any,
    contract: DataContract,
    *,
    authorized: bool = False,
    sample_rows: int = 10000,
    include_examples: bool = False,
    redactor: Redactor | None = None,
) -> ContractResult:  # pragma: no cover - exercised by Spark integration tests
    """Check a bounded sample of ``df`` against a contract (runs Spark jobs: deep mode only)."""
    if not authorized:
        raise AuthorizationRequiredError(
            "validating a data contract reads data; pass authorized=True (deep investigation mode)"
        )
    from pyspark.sql import functions as F

    red = redactor or DEFAULT_REDACTOR
    sample = df.limit(int(sample_rows))
    actual = normalize_schema(df.schema)
    expected = {c.name: c.type for c in contract.columns if c.type}
    diff = None
    if expected:
        diff = compare_schemas(
            dict(expected.items()), {k: actual.get(k, "<missing>").replace(" not null", "") for k in expected}
        )
    aggs = [F.count(F.lit(1)).alias("__n")]
    present = [c for c in contract.columns if c.name in df.columns]
    for c in present:
        col = F.col(f"`{c.name}`")
        aggs.append(F.sum(F.when(col.isNull(), 1).otherwise(0)).alias(f"{c.name}__nulls"))
        if c.allowed is not None:
            aggs.append(
                F.sum(F.when(col.isNotNull() & ~col.isin(list(c.allowed)), 1).otherwise(0)).alias(f"{c.name}__allowed")
            )
        if c.min is not None:
            aggs.append(F.sum(F.when(col < F.lit(c.min), 1).otherwise(0)).alias(f"{c.name}__min"))
        if c.max is not None:
            aggs.append(F.sum(F.when(col > F.lit(c.max), 1).otherwise(0)).alias(f"{c.name}__max"))
        if c.pattern is not None:
            aggs.append(
                F.sum(F.when(col.isNotNull() & ~col.cast("string").rlike(c.pattern), 1).otherwise(0)).alias(
                    f"{c.name}__pattern"
                )
            )
        if c.unique:
            aggs.append((F.count(col) - F.countDistinct(col)).alias(f"{c.name}__dupes"))
    row = sample.agg(*aggs).collect()[0].asDict()
    n = int(row.pop("__n") or 0)
    violations: list[ContractViolation] = []
    for c in contract.columns:
        if c.name not in df.columns:
            violations.append(ContractViolation(c.name, "missing-column", n, n, "column is absent"))
            continue
        nulls = int(row.get(f"{c.name}__nulls") or 0)
        if not c.nullable and nulls:
            violations.append(ContractViolation(c.name, "not-null", nulls, n))
        if contract.max_null_fraction is not None and n and nulls / n > contract.max_null_fraction:
            violations.append(ContractViolation(c.name, "null-fraction", nulls, n, f"{nulls / n:.1%} nulls"))
        for key, rule in (
            ("allowed", "allowed-values"),
            ("min", "below-min"),
            ("max", "above-max"),
            ("pattern", "pattern"),
            ("dupes", "unique"),
        ):
            cnt = int(row.get(f"{c.name}__{key}") or 0)
            if cnt:
                v = ContractViolation(c.name, rule, cnt, n)
                if include_examples:
                    v.examples = [red.redact_text(str(r[0]))[:100] for r in sample.select(c.name).limit(3).collect()]
                violations.append(v)
    return ContractResult(contract.dataset, n, violations, diff, sampled=True)


def files_in_error(text: str, limit: int = 10) -> list[str]:
    """Input files or paths named in an error message (for 'which file was bad?')."""
    out: list[str] = []
    for m in _FILE_IN_ERROR.finditer(text or ""):
        p = (m.group("path") or m.group("path2") or "").rstrip(".:;")
        if p and p not in out:
            out.append(p)
        if len(out) >= limit:
            break
    return out

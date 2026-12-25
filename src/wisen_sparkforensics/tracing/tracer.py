"""DataFrame transformation tracing with explicit wrappers (instrumented mode).

``trace.track(df)`` returns a thin proxy. Transformations called on the proxy return new proxies
and record a node (type, parents, call site, optional schema summary and plan fingerprint);
actions are timed and their exceptions recorded. Nothing is monkey-patched, no Spark action is
triggered to record a transformation, and DataFrames that were not tracked are not affected.

Transformations are *lazy*: a node records when the plan was built, not when it ran. Spark's
optimizer may merge, reorder or remove transformations, so attributing a runtime failure to one
transformation is reported as exact only when the failing stack trace names the transformation's
own call site; otherwise all transformations upstream of the failing action are candidates.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import networkx as nx

from ..exception_intelligence.analyzer import ExceptionAnalyzer
from ..models.execution import ExecutionModel
from ..utils.ids import short_hash

TRANSFORMS = frozenset(
    {
        "select",
        "selectExpr",
        "filter",
        "where",
        "withColumn",
        "withColumns",
        "withColumnRenamed",
        "withColumnsRenamed",
        "drop",
        "dropDuplicates",
        "drop_duplicates",
        "distinct",
        "join",
        "crossJoin",
        "union",
        "unionAll",
        "unionByName",
        "intersect",
        "intersectAll",
        "subtract",
        "exceptAll",
        "orderBy",
        "sort",
        "sortWithinPartitions",
        "repartition",
        "repartitionByRange",
        "coalesce",
        "limit",
        "sample",
        "na",
        "fillna",
        "dropna",
        "replace",
        "alias",
        "hint",
        "withWatermark",
        "transform",
        "toDF",
        "explode",
        "melt",
        "unpivot",
        "observe",
        "localCheckpoint",
        "checkpoint",
        "cache",
        "persist",
        "unpersist",
    }
)
GROUPING = frozenset({"groupBy", "groupby", "rollup", "cube", "groupingSets"})
GROUPED_OUT = frozenset(
    {
        "agg",
        "count",
        "sum",
        "avg",
        "mean",
        "min",
        "max",
        "pivot",
        "apply",
        "applyInPandas",
        "applyInArrow",
        "cogroup",
        "flatMapGroupsWithState",
        "applyInPandasWithState",
    }
)
ACTIONS = frozenset(
    {
        "count",
        "collect",
        "take",
        "first",
        "head",
        "show",
        "toPandas",
        "foreach",
        "foreachPartition",
        "toLocalIterator",
        "isEmpty",
        "tail",
        "toArrow",
        "describe",
        "summary",
    }
)
WRITE_ACTIONS = frozenset(
    {"save", "parquet", "csv", "json", "orc", "text", "saveAsTable", "insertInto", "jdbc", "start", "toTable"}
)
_SKIP_FILES = ("wisen_sparkforensics", "pyspark", "py4j", "contextlib", "<frozen")


def _callsite() -> dict[str, Any]:
    for fr in inspect.stack()[2:12]:
        fn = fr.filename.replace("\\", "/")
        if not any(s in fn for s in _SKIP_FILES):
            return {
                "file": fn.rsplit("/", 1)[-1],
                "path": fn,
                "line": fr.lineno,
                "function": fr.function,
                "code": (fr.code_context[0].strip()[:200] if fr.code_context else ""),
            }
    return {}


@dataclass
class TraceNode:
    id: str
    name: str
    op: str
    parents: list[str]
    callsite: dict[str, Any]
    created_ms: int
    schema: str | None = None
    columns: int | None = None
    plan_fingerprint: str | None = None
    possibly_udf: bool = False
    error: dict[str, Any] | None = None
    annotations: dict[str, Any] = field(default_factory=dict)


@dataclass
class ActionRecord:
    id: str
    node: str
    action: str
    callsite: dict[str, Any]
    start_ms: int
    end_ms: int | None = None
    succeeded: bool | None = None
    error: dict[str, Any] | None = None
    localization: dict[str, Any] | None = None
    job_ids: list[int] = field(default_factory=list)

    @property
    def duration_ms(self) -> int | None:
        return None if self.end_ms is None else self.end_ms - self.start_ms


def _plan_fingerprint(df: Any) -> str | None:
    """Fingerprint of the analyzed logical plan, via a version-isolated adapter (classic sessions only)."""
    from ..adapters.spark import logical_plan_text

    text = logical_plan_text(df)
    if not text:
        return None
    import re

    norm = re.sub(r"#\d+L?", "#", text)
    return "lp:" + hashlib.sha256(norm.encode()).hexdigest()[:16]


class PipelineTrace:
    def __init__(
        self,
        spark: Any = None,
        name: str = "pipeline",
        *,
        capture_schema: bool = True,
        capture_plan: bool = False,
        max_nodes: int = 5000,
    ) -> None:
        self.spark = spark
        self.name = name
        self.capture_schema = capture_schema
        self.capture_plan = capture_plan
        self.max_nodes = max_nodes
        self.nodes: dict[str, TraceNode] = {}
        self.actions: list[ActionRecord] = []
        self.steps: list[dict[str, Any]] = []
        self.started_ms = int(time.time() * 1000)
        self.ended_ms: int | None = None
        self.notes: list[str] = []
        self._analyzer = ExceptionAnalyzer()

    # ------------------------------------------------------------------ recording
    def _node(self, df: Any, name: str, op: str, parents: list[str], *, args: tuple[Any, ...] = ()) -> TraceNode:
        nid = f"T{len(self.nodes) + 1:04d}"
        node = TraceNode(nid, name, op, parents, _callsite(), int(time.time() * 1000))
        if df is not None and self.capture_schema:
            try:
                st = df.schema
                node.columns = len(st.fields)
                node.schema = st.simpleString()[:2000]
            except Exception as exc:  # noqa: BLE001 - schema resolution may fail; record it, never hide it
                node.error = {"stage": "schema", "class": type(exc).__name__, "message": str(exc)[:500]}
        if df is not None and self.capture_plan:
            node.plan_fingerprint = _plan_fingerprint(df)
        node.possibly_udf = any("udf" in repr(a).lower() or "<lambda>" in repr(a) for a in args)
        if df is not None and self.capture_plan:
            from ..adapters.spark import python_eval_count

            evals = python_eval_count(df)
            if evals is not None:
                node.annotations["python_evals"] = evals
                parent_evals = max(
                    (self.nodes[p].annotations.get("python_evals", 0) for p in parents if p in self.nodes), default=0
                )
                if evals > parent_evals:
                    node.possibly_udf = True
        if len(self.nodes) < self.max_nodes:
            self.nodes[nid] = node
        else:
            self.notes.append("node limit reached; later transformations were not recorded")
        return node

    def track(self, df: Any, name: str = "source") -> TracedDataFrame:
        node = self._node(df, name, "source", [])
        return TracedDataFrame(df, self, node.id)

    def ancestors(self, node_id: str) -> list[str]:
        seen: list[str] = []
        stack = [node_id]
        while stack:
            n = stack.pop()
            if n in seen or n not in self.nodes:
                continue
            seen.append(n)
            stack.extend(self.nodes[n].parents)
        return seen

    def localize(self, node_id: str, analysis: Any) -> dict[str, Any]:
        cands = self.ancestors(node_id)
        frames = [f for e in (analysis.cause_chain if analysis else []) for f in e.frames if f.language == "python"]
        for nid in cands:
            cs = self.nodes[nid].callsite
            for f in frames:
                if cs and f.module.replace("\\", "/").endswith(cs.get("file", "\x00")) and f.line == cs.get("line"):
                    return {
                        "exact": True,
                        "node": nid,
                        "reason": "the failing stack trace names this transformation's call site",
                    }
        udf = [n for n in cands if self.nodes[n].possibly_udf]
        return {
            "exact": False,
            "candidates": cands,
            "udf_candidates": udf,
            "reason": "Spark executes the plan as a whole and may fuse or reorder transformations; any upstream "
            "transformation can be responsible" + ("; UDF steps listed first" if udf else ""),
        }

    def run_action(self, node_id: str, action: str, fn: Callable[[], Any]) -> Any:
        rec = ActionRecord(f"A{len(self.actions) + 1:04d}", node_id, action, _callsite(), int(time.time() * 1000))
        self.actions.append(rec)
        try:
            out = fn()
        except Exception as exc:
            rec.end_ms = int(time.time() * 1000)
            rec.succeeded = False
            res = self._analyzer.analyze(exc)
            rec.error = {
                "class": type(exc).__name__,
                "fingerprint": res.fingerprint,
                "kinds": [k.kind for k in res.kinds],
                "message": str(exc).split("\n", 1)[0][:500],
            }
            rec.localization = self.localize(node_id, res)
            raise
        rec.end_ms = int(time.time() * 1000)
        rec.succeeded = True
        return out

    @contextmanager
    def step(self, name: str) -> Iterator[None]:
        """Mark a user-defined pipeline step (driver-side code between transformations)."""
        rec: dict[str, Any] = {"name": name, "start_ms": int(time.time() * 1000), "callsite": _callsite()}
        self.steps.append(rec)
        try:
            yield
            rec["succeeded"] = True
        except Exception as exc:
            rec["succeeded"] = False
            rec["error"] = {"class": type(exc).__name__, "message": str(exc)[:500]}
            raise
        finally:
            rec["end_ms"] = int(time.time() * 1000)

    def annotate(self, node: TracedDataFrame | str, **notes: Any) -> None:
        nid = node if isinstance(node, str) else node._trace_node
        if nid in self.nodes:
            self.nodes[nid].annotations.update(notes)

    # ------------------------------------------------------------------ analysis
    def graph(self) -> Any:
        g = nx.DiGraph()
        for n in self.nodes.values():
            g.add_node(n.id, op=n.op, name=n.name)
            for p in n.parents:
                g.add_edge(p, n.id)
        for a in self.actions:
            g.add_node(a.id, op=f"action:{a.action}")
            g.add_edge(a.node, a.id)
        return g

    def correlate_jobs(self, model: ExecutionModel) -> int:
        """Attach Spark job ids to actions whose call site appears in the job description (no clocks involved)."""
        n = 0
        for a in self.actions:
            cs = a.callsite
            if not cs:
                continue
            key = f"{cs.get('file')}:{cs.get('line')}"
            a.job_ids = [j.job_id for j in model.jobs if key in (j.description or "")]
            n += bool(a.job_ids)
        return n

    def failed_actions(self) -> list[ActionRecord]:
        return [a for a in self.actions if a.succeeded is False]

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "wisen-sparkforensics/pipeline-trace",
            "name": self.name,
            "started_ms": self.started_ms,
            "ended_ms": self.ended_ms,
            "nodes": [n.__dict__ for n in self.nodes.values()],
            "actions": [{**a.__dict__, "duration_ms": a.duration_ms} for a in self.actions],
            "steps": self.steps,
            "notes": [
                *self.notes,
                "transformation nodes record plan construction (lazy); actions record distributed execution",
            ],
        }

    def export(self, path: str | Path) -> Path:
        p = Path(path)
        p.write_text(json.dumps(self.to_dict(), indent=1, default=str), encoding="utf-8")
        return p


class _Traced:
    __slots__ = ("_trace", "_trace_node", "_wrapped")
    _wrapped: Any
    _trace: PipelineTrace
    _trace_node: str

    def __init__(self, wrapped: Any, trace: PipelineTrace, node: str) -> None:
        object.__setattr__(self, "_wrapped", wrapped)
        object.__setattr__(self, "_trace", trace)
        object.__setattr__(self, "_trace_node", node)

    def __repr__(self) -> str:
        return f"Traced({self._wrapped!r}, node={self._trace_node})"


def _unwrap(x: Any) -> Any:
    return x._wrapped if isinstance(x, _Traced) else x


class TracedDataFrame(_Traced):
    """Proxy over a DataFrame. Unknown attributes pass through untouched."""

    def __getattr__(self, item: str) -> Any:
        attr = getattr(self._wrapped, item)
        trace, node = self._trace, self._trace_node
        if item == "write" or item == "writeStream":
            return TracedWriter(attr, trace, node)
        if not callable(attr):
            if item == "na":
                return _TracedNA(attr, trace, node)
            return attr
        if item in TRANSFORMS:

            def transform(*args: Any, **kwargs: Any) -> Any:
                parents = [node] + [a._trace_node for a in args if isinstance(a, _Traced)]
                try:
                    out = attr(*[_unwrap(a) for a in args], **{k: _unwrap(v) for k, v in kwargs.items()})
                except Exception as exc:
                    n = trace._node(None, item, item, parents, args=args)
                    n.error = {
                        "stage": "construction",
                        "class": type(exc).__name__,
                        "message": str(exc).split("\n", 1)[0][:500],
                        "fingerprint": trace._analyzer.analyze(exc).fingerprint,
                    }
                    raise
                if not hasattr(out, "schema"):
                    return out
                n = trace._node(out, item, item, parents, args=args)
                return TracedDataFrame(out, trace, n.id)

            return transform
        if item in GROUPING:

            def group(*args: Any, **kwargs: Any) -> Any:
                return TracedGrouped(attr(*args, **kwargs), trace, node, item)

            return group
        if item in ACTIONS:

            def action(*args: Any, **kwargs: Any) -> Any:
                return trace.run_action(node, item, lambda: attr(*args, **kwargs))

            return action
        return attr

    def __getitem__(self, item: Any) -> Any:
        return self._wrapped[item]

    @property
    def unwrap(self) -> Any:
        return self._wrapped


class _TracedNA(_Traced):
    def __getattr__(self, item: str) -> Any:
        attr = getattr(self._wrapped, item)

        def fn(*args: Any, **kwargs: Any) -> Any:
            out = attr(*args, **kwargs)
            n = self._trace._node(out, f"na.{item}", f"na.{item}", [self._trace_node], args=args)
            return TracedDataFrame(out, self._trace, n.id)

        return fn


class TracedGrouped(_Traced):
    __slots__ = ("_op",)

    def __init__(self, wrapped: Any, trace: PipelineTrace, node: str, op: str) -> None:
        super().__init__(wrapped, trace, node)
        object.__setattr__(self, "_op", op)

    def __getattr__(self, item: str) -> Any:
        attr = getattr(self._wrapped, item)
        if item in GROUPED_OUT and callable(attr):

            def agg(*args: Any, **kwargs: Any) -> Any:
                out = attr(*[_unwrap(a) for a in args], **kwargs)
                if item == "pivot":
                    return TracedGrouped(out, self._trace, self._trace_node, self._op)
                n = self._trace._node(out, f"{self._op}.{item}", f"{self._op}.{item}", [self._trace_node], args=args)
                return TracedDataFrame(out, self._trace, n.id)

            return agg
        return attr


class TracedWriter(_Traced):
    def __getattr__(self, item: str) -> Any:
        attr = getattr(self._wrapped, item)
        if not callable(attr):
            return attr
        if item in WRITE_ACTIONS:

            def write(*args: Any, **kwargs: Any) -> Any:
                return self._trace.run_action(self._trace_node, f"write.{item}", lambda: attr(*args, **kwargs))

            return write

        def chain(*args: Any, **kwargs: Any) -> Any:
            out = attr(*args, **kwargs)
            # builder methods (mode, format, option, partitionBy...) return the writer itself or a new writer
            return TracedWriter(out, self._trace, self._trace_node) if out is not None else out

        return chain


@contextmanager
def trace_pipeline(spark: Any = None, name: str = "pipeline", **kwargs: Any) -> Iterator[PipelineTrace]:
    """Trace DataFrame construction and actions inside the block.

    .. code-block:: python

        with trace_pipeline(spark, name="customer_etl") as trace:
            df = trace.track(spark.read.parquet(path), name="source")
            df = df.filter("amount > 0").groupBy("customer_id").sum("amount")
            df.write.mode("overwrite").parquet(out)
        trace.export("pipeline-trace.json")
    """
    trace = PipelineTrace(spark, name, **kwargs)
    try:
        yield trace
    finally:
        trace.ended_ms = int(time.time() * 1000)


def trace_id(*parts: object) -> str:
    return "TR-" + short_hash(*parts)

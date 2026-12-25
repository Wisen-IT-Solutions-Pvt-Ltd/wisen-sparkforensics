"""SQL execution forensics: failed executions, plan structure, AQE changes and operator hints.

Operator-level attribution is approximate. Spark fuses operators into whole-stage-codegen
stages, so a task stack trace names generated code or a physical operator class at best; the
analysis maps those class names to operators and says so when it cannot.
SQL text and plan literals are redacted at parse time when SQL literal redaction is on.
Nothing extracted from logs is ever executed.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from ..models.execution import ExecutionModel, SQLExecution

JOIN_OPS = ("SortMergeJoin", "BroadcastHashJoin", "ShuffledHashJoin", "BroadcastNestedLoopJoin", "CartesianProduct")
_FRAME_HINTS = {
    "HashAggregateExec": "HashAggregate",
    "ObjectHashAggregateExec": "ObjectHashAggregate",
    "SortAggregateExec": "SortAggregate",
    "SortMergeJoinExec": "SortMergeJoin",
    "BroadcastHashJoinExec": "BroadcastHashJoin",
    "ShuffledHashJoinExec": "ShuffledHashJoin",
    "BroadcastNestedLoopJoinExec": "BroadcastNestedLoopJoin",
    "BroadcastExchangeExec": "BroadcastExchange",
    "ShuffleExchangeExec": "Exchange",
    "FileScanRDD": "Scan",
    "ParquetFileFormat": "Scan parquet",
    "VectorizedParquetRecordReader": "Scan parquet",
    "OrcFileFormat": "Scan orc",
    "CSVFileFormat": "Scan csv",
    "JsonFileFormat": "Scan json",
    "WindowExec": "Window",
    "SortExec": "Sort",
    "GenerateExec": "Generate",
    "PythonUDFRunner": "BatchEvalPython",
    "ArrowPythonRunner": "ArrowEvalPython",
    "FileFormatWriter": "write",
    "InsertIntoHadoopFsRelationCommand": "write",
}


@dataclass
class SQLExecutionView:
    execution: SQLExecution
    failed: bool
    joins_initial: list[str]
    joins_final: list[str]
    plan_changed: bool
    join_strategy_changed: bool
    operator_count: int
    failed_stages: list[str] = field(default_factory=list)
    failed_tasks: int = 0
    operator_hints: Counter[str] = field(default_factory=Counter)

    def to_dict(self) -> dict[str, Any]:
        e = self.execution
        return {
            "execution_id": e.execution_id,
            "description": e.description[:200],
            "failed": self.failed,
            "error": (e.error_message or "")[:300] or None,
            "jobs": e.job_ids,
            "operators": self.operator_count,
            "joins_initial": self.joins_initial,
            "joins_final": self.joins_final,
            "plan_changed_by_aqe": self.plan_changed,
            "failed_stages": self.failed_stages,
            "operator_hints": dict(self.operator_hints),
        }


@dataclass
class SQLAnalysis:
    executions: list[SQLExecutionView]

    def failed(self) -> list[SQLExecutionView]:
        return [v for v in self.executions if v.failed]

    def view(self, execution_id: int) -> SQLExecutionView | None:
        return next((v for v in self.executions if v.execution.execution_id == execution_id), None)


def _joins(names: list[str]) -> list[str]:
    return [n for n in names if n.startswith(JOIN_OPS)]


def operator_hints(text: str) -> Counter[str]:
    hints: Counter[str] = Counter()
    for cls, op in _FRAME_HINTS.items():
        n = len(re.findall(rf"\b{cls}\b", text))
        if n:
            hints[op] += n
    return hints


def analyze_sql(model: ExecutionModel) -> SQLAnalysis:
    views = []
    stage_by_sql: dict[int, list[str]] = {}
    for st in model.stages:
        if st.sql_execution_id is not None and st.status == "FAILED":
            stage_by_sql.setdefault(st.sql_execution_id, []).append(st.key)
    task_texts: dict[int, list[str]] = {}
    stage_sql = {(s.stage_id, s.attempt): s.sql_execution_id for s in model.stages}
    for t in model.task_failures:
        sid = stage_sql.get((t.stage_id, t.stage_attempt))
        if sid is not None and t.stack_trace:
            lst = task_texts.setdefault(sid, [])
            if len(lst) < 20:
                lst.append(t.stack_trace)
    for q in model.sql:
        initial = [o.name for o in q.operators]
        final = [o.name for o in q.final_operators] or initial
        ji, jf = _joins(initial), _joins(final)
        hints: Counter[str] = Counter()
        for text in task_texts.get(q.execution_id, []):
            hints.update(operator_hints(text))
        failed_tasks = len(task_texts.get(q.execution_id, []))
        views.append(
            SQLExecutionView(
                execution=q,
                failed=q.failed or bool(stage_by_sql.get(q.execution_id)),
                joins_initial=ji,
                joins_final=jf,
                plan_changed=bool(q.final_plan_fingerprint and q.final_plan_fingerprint != q.plan_fingerprint),
                join_strategy_changed=bool(q.final_operators) and sorted(_strip(ji)) != sorted(_strip(jf)),
                operator_count=len(final),
                failed_stages=stage_by_sql.get(q.execution_id, []),
                failed_tasks=failed_tasks,
                operator_hints=hints,
            )
        )
    return SQLAnalysis(views)


def _strip(names: list[str]) -> list[str]:
    return [n.split(" ")[0] for n in names]

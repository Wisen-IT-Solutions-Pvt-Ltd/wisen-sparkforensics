"""Optional disk-backed task index (SQLite).

The parser keeps bounded summaries in memory. When an investigation needs every task attempt
(for example ``investigate task --task-id`` on a log with millions of tasks), pass a
:class:`TaskIndex` and each ``TaskEnd`` row is written to disk in batches instead of memory.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

COLUMNS = (
    "task_id",
    "stage_id",
    "stage_attempt",
    "idx",
    "attempt",
    "executor_id",
    "host",
    "launch_ms",
    "finish_ms",
    "duration_ms",
    "status",
    "reason",
    "exception_class",
    "speculative",
    "locality",
    "gc_ms",
    "input_bytes",
    "shuffle_read_bytes",
    "shuffle_write_bytes",
    "spill_bytes",
    "peak_exec_mem",
    "result_bytes",
)
_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS tasks ({", ".join(f"{c}" for c in COLUMNS)});
CREATE INDEX IF NOT EXISTS ix_task ON tasks(task_id);
CREATE INDEX IF NOT EXISTS ix_stage ON tasks(stage_id, stage_attempt);
CREATE INDEX IF NOT EXISTS ix_exec ON tasks(executor_id);
"""


class TaskIndex:
    def __init__(self, path: str | Path, *, batch_size: int = 5000, max_bytes: int | None = None) -> None:
        self.path = Path(path)
        self.batch_size = batch_size
        self.max_bytes = max_bytes
        self.conn = sqlite3.connect(self.path)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=OFF")
        self.conn.executescript(_SCHEMA)
        self._pending: list[tuple[Any, ...]] = []
        self.rows = 0
        self.full = False

    def add(self, row: dict[str, Any]) -> None:
        if self.full:
            return
        self._pending.append(tuple(row.get(c) for c in COLUMNS))
        if len(self._pending) >= self.batch_size:
            self.flush()

    def flush(self) -> None:
        if not self._pending:
            return
        placeholders = ",".join("?" * len(COLUMNS))
        # only "?" placeholders are interpolated; every value is bound
        sql = f"INSERT INTO tasks VALUES ({placeholders})"  # nosec B608
        self.conn.executemany(sql, self._pending)
        self.conn.commit()
        self.rows += len(self._pending)
        self._pending.clear()
        if self.max_bytes is not None and self.path.exists() and self.path.stat().st_size > self.max_bytes:
            self.full = True

    def query(
        self,
        *,
        task_id: int | None = None,
        stage_id: int | None = None,
        executor_id: str | None = None,
        status: str | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        self.flush()
        where, args = [], []
        for col, val in (
            ("task_id", task_id),
            ("stage_id", stage_id),
            ("executor_id", executor_id),
            ("status", status),
        ):
            if val is not None:
                where.append(f"{col} = ?")
                args.append(val)
        # column names come from the fixed tuple above; every value is bound
        cond = " WHERE " + " AND ".join(where) if where else ""
        sql = "SELECT * FROM tasks" + cond + " ORDER BY launch_ms LIMIT ?"  # nosec B608
        args.append(int(limit))
        cur = self.conn.execute(sql, args)
        names = [d[0] for d in cur.description]
        return [dict(zip(names, r, strict=False)) for r in cur.fetchall()]

    def iter_all(self) -> Iterator[dict[str, Any]]:
        self.flush()
        cur = self.conn.execute("SELECT * FROM tasks ORDER BY launch_ms")
        names = [d[0] for d in cur.description]
        for r in cur:
            yield dict(zip(names, r, strict=False))

    def close(self) -> None:
        self.flush()
        self.conn.close()

    def __enter__(self) -> TaskIndex:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

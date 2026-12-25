"""Every built-in rule has a positive scenario, and none fires on a healthy run.

Positive scenarios are synthetic event logs in Spark's JSON format (tests/builders.py), logs, GC
logs and platform records. Targeted negatives check that discriminating rules stay silent on the
look-alike case (expected removal vs failure, slow executor vs data skew, ...).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from builders import (
    GB,
    MB,
    OOM_TRACE,
    T0,
    EventLogBuilder,
    exception_failure,
    executor_lost,
    fetch_failed,
    make_context,
    make_inputs,
    metrics,
    simple_app,
)
from wisen_sparkforensics.comparison.summary import RunSummary, StageSummary, summarize, workload_fingerprint
from wisen_sparkforensics.config import ForensicsConfig, Limits
from wisen_sparkforensics.core.inputs import InvestigationInputs, UserException
from wisen_sparkforensics.models.execution import ParseDiagnostics
from wisen_sparkforensics.rules.context import RuleContext
from wisen_sparkforensics.rules.engine import RuleEngine
from wisen_sparkforensics.rules.registry import default_registry
from wisen_sparkforensics.sources.platform import PlatformEvent, PlatformEvidence
from wisen_sparkforensics.tracing.tracer import ActionRecord, PipelineTrace, TraceNode

REGISTRY = default_registry()

PY = 'org.apache.spark.api.python.PythonException: Traceback (most recent call last):\n  File "/opt/spark/python/pyspark/worker.py", line 1247, in main\n    process()\n  File "/home/etl/udfs.py", line 7, in parse\n    {line}\n{exc}'

#: exception-driven rules: a failing task carrying this text is enough
TEXTS: dict[str, str] = {
    "MEM001": OOM_TRACE,
    "MEM002": "java.lang.OutOfMemoryError: GC overhead limit exceeded",
    "MEM003": "java.lang.OutOfMemoryError: Direct buffer memory\n\tat java.nio.Bits.reserveMemory(Bits.java:175)",
    "MEM005": PY.format(line="x = [0] * 10**10", exc="MemoryError"),
    "MEM010": "org.apache.spark.memory.SparkOutOfMemoryError: [UNABLE_TO_ACQUIRE_MEMORY] Unable to acquire 65536 bytes of memory, got 0.",
    "EXEC012": "org.apache.spark.SparkException: Python worker exited unexpectedly (crashed)",
    "EXEC013": "java.io.IOException: No space left on device\n\tat java.io.FileOutputStream.writeBytes(Native Method)",
    "DRV002": "org.apache.spark.SparkException: Job aborted due to stage failure: Total size of serialized results of 20 tasks (1050.0 MiB) is bigger than spark.driver.maxResultSize (1024.0 MiB)",
    "DRV006": "org.apache.spark.SparkException: Error initializing SparkContext: Could not parse Master URL: 'yarm'",
    "DRV008": "org.apache.spark.SparkException: Cannot broadcast the table that is larger than 8.0 GiB: 9.0 GiB",
    "DRV011": "py4j.protocol.Py4JNetworkError: Answer from Java side is empty",
    "DRV013": "java.lang.IllegalStateException: Cannot call methods on a stopped SparkContext.",
    "DRV014": "org.apache.spark.SparkException: Job 3 cancelled part of cancelled job group etl-group",
    "SHF003": "org.apache.spark.shuffle.MetadataFetchFailedException: Missing an output location for shuffle 2 partition 7",
    "SHF004": "java.io.IOException: Failed to connect to node-3/10.0.0.3:7337",
    "SHF009": "java.io.IOException: Stream is corrupted\n\tat net.jpountz.lz4.LZ4BlockInputStream.refill(LZ4BlockInputStream.java:202)",
    "DQ001": "org.apache.spark.sql.execution.datasources.SchemaColumnConvertNotSupportedException: column: [amount], physicalType: INT32, logicalType: string",
    "DQ002": "org.apache.spark.SparkException: [MALFORMED_RECORD_IN_PARSING] Malformed records are detected in record parsing: [null]. Parse Mode: FAILFAST.",
    "DQ003": "java.lang.RuntimeException: file:/data/in/part-0001.parquet is not a Parquet file. Expected magic number at tail",
    "DQ004": "org.apache.spark.SparkDateTimeException: [CANNOT_PARSE_TIMESTAMP] Text '2024-13-01' could not be parsed",
    "DQ005": "org.apache.spark.SparkArithmeticException: [ARITHMETIC_OVERFLOW] long overflow. SQLSTATE: 22003",
    "DQ006": "java.nio.charset.MalformedInputException: Input length = 1",
    "DQ007": PY.format(line="return s.strip()", exc="AttributeError: 'NoneType' object has no attribute 'strip'"),
    "DQ008": "org.apache.spark.SparkArithmeticException: [DIVIDE_BY_ZERO] Division by zero. Use `try_divide` to tolerate divisor being 0. SQLSTATE: 22012",
    "DQ009": 'org.apache.spark.SparkNumberFormatException: [CAST_INVALID_INPUT] The value \'abc\' of the type "STRING" cannot be cast to "INT"',
    "DQ010": "java.lang.RuntimeException: Failed to cast value `x` to `IntegerType` for partition column `dt`",
    "SER001": "org.apache.spark.SparkException: Task not serializable\nCaused by: java.io.NotSerializableException: com.acme.DbClient\nSerialization stack:\n\t- object not serializable (class: com.acme.DbClient, value: com.acme.DbClient@1)",
    "SER002": "_pickle.PicklingError: Could not serialize object: TypeError: cannot pickle '_thread.RLock' object",
    "SER003": "com.esotericsoftware.kryo.KryoException: Buffer overflow. Available: 0, required: 1048576",
    "SER004": "java.lang.IllegalArgumentException: Class is not registered: com.acme.Order",
    "SER005": PY.format(
        line="return pd.Series(x)",
        exc="pyarrow.lib.ArrowInvalid: Could not convert 'x' with type str: tried to convert to int64",
    ),
    "SER006": "net.razorvine.pickle.PickleException: expected zero arguments for construction of ClassDict",
    "SER007": "org.apache.spark.SparkException: Job aborted due to stage failure: Serialized task 12:0 was 300000000 bytes, which exceeds max allowed: spark.rpc.message.maxSize (134217728 bytes).",
    "SER009": "java.io.InvalidClassException: com.acme.Order; local class incompatible: stream classdesc serialVersionUID = 1, local class serialVersionUID = 2",
    "SER010": "org.apache.spark.api.python.PythonException: [RESULT_COLUMNS_MISMATCH_FOR_PANDAS_UDF] Column names of the returned pandas.DataFrame do not match specified schema.",
    "DEP001": "java.lang.ClassNotFoundException: org.postgresql.Driver\n\tat java.net.URLClassLoader.findClass(URLClassLoader.java:445)",
    "DEP002": "java.lang.NoSuchMethodError: 'com.fasterxml.jackson.databind.JsonMappingException com.fasterxml.jackson.databind.JsonMappingException.from()'",
    "DEP003": PY.format(line="import shapely", exc="ModuleNotFoundError: No module named 'shapely'"),
    "DEP006": "org.apache.spark.api.python.PythonException: [PYTHON_VERSION_MISMATCH] Python in worker has different version (3, 10) than that in driver 3.11",
    "DEP010": "java.lang.UnsatisfiedLinkError: org.xerial.snappy.SnappyNative.maxCompressedLength(I)I",
    "STR006": "org.apache.spark.sql.execution.streaming.state.StateSchemaNotCompatible: Provided schema doesn't match to the schema for existing state!",
    "STR007": "java.lang.IllegalStateException: Log file was malformed: failed to read correct log version from hdfs:/chk/offsets/12",
    "STR008": "org.apache.kafka.common.errors.TimeoutException: Timeout of 60000ms expired before the position for partition orders-0 could be determined",
    "STR009": "java.lang.IllegalStateException: Partition orders-0's offset was changed from 100 to 50, some data may have been lost. Set failOnDataLoss to false",
    "STR010": "org.apache.spark.api.python.PythonException: [FOREACH_BATCH_USER_FUNCTION_ERROR] An error occurred in the user provided function in foreach batch sink.",
    "SQL002": "org.apache.spark.sql.AnalysisException: [TABLE_OR_VIEW_NOT_FOUND] The table or view `sales`.`orders` cannot be found.",
    "SQL003": "org.apache.spark.sql.AnalysisException: [UNRESOLVED_COLUMN.WITH_SUGGESTION] A column, variable, or function parameter with name `amt` cannot be resolved.",
    "SQL004": "org.apache.spark.SparkException: [INTERNAL_ERROR] Couldn't find amount#12 in [id#1]",
    "SQL005": "org.apache.spark.sql.AnalysisException: [UNSUPPORTED_FEATURE.LATERAL_JOIN_USING] The feature is not supported",
    "SQL006": "org.apache.spark.SparkException: Could not execute broadcast in 300 secs. You can increase the timeout via spark.sql.broadcastTimeout",
    "SQL009": "org.apache.spark.sql.catalyst.parser.ParseException: [PARSE_SYNTAX_ERROR] Syntax error at or near 'FORM'.",
    "SQL010": "org.apache.spark.sql.AnalysisException: [AMBIGUOUS_REFERENCE] Reference `id` is ambiguous, could be: [`a`.`id`, `b`.`id`].",
    "SQL011": "org.apache.spark.sql.AnalysisException: [PATH_ALREADY_EXISTS] Path file:/out/report already exists.",
    "SQL012": 'org.apache.spark.sql.AnalysisException: [DATATYPE_MISMATCH.BINARY_OP_DIFF_TYPES] Cannot resolve "(a + b)" due to data type mismatch',
    "SQL014": "org.apache.spark.SparkException: [TASK_WRITE_FAILED] Task failed while writing rows to file:/out.",
    "NET001": "org.apache.spark.rpc.RpcTimeoutException: Futures timed out after [120 seconds]. This timeout is controlled by spark.rpc.askTimeout",
    "NET002": "java.net.ConnectException: Connection refused: db-host/10.0.0.9:5432",
    "NET003": "java.net.UnknownHostException: metastore.internal",
    "NET006": "javax.net.ssl.SSLHandshakeException: PKIX path building failed",
    "STO001": "org.apache.spark.SparkException: Job aborted.\nCaused by: java.io.IOException: Failed to rename s3a://bucket/_temporary/0/part-0 to s3a://bucket/part-0",
    "STO002": "com.amazonaws.services.s3.model.AmazonS3Exception: Slow Down (Service: Amazon S3; Status Code: 503; Error Code: SlowDown)",
    "STO003": "java.io.FileNotFoundException: File does not exist: /data/landing/2026-12-24/part-0.parquet\nIt is possible the underlying files have been updated.",
    "STO004": "org.apache.hadoop.hdfs.BlockMissingException: Could not obtain block: BP-1:blk_1001 file=/data/x",
    "STO005": "java.io.IOException: Failed to create local dir in /mnt/spark/blockmgr-1",
    "STO006": "io.delta.exceptions.ConcurrentAppendException: Files were added to partition [dt=2026-12-24] by a concurrent update.",
    "STO007": "org.apache.iceberg.exceptions.CommitFailedException: Cannot commit db.orders because base metadata location 'x' is not same as the current table metadata location 'y'.",
    "PERM001": 'org.apache.hadoop.security.AccessControlException: Permission denied: user=etl, access=WRITE, inode="/data"',
    "PERM002": "java.nio.file.AccessDeniedException: s3a://bucket/x: getFileStatus on s3a://bucket/x: Forbidden (Service: Amazon S3; Status Code: 403; Error Code: 403 Forbidden)",
    "PERM003": "com.amazonaws.services.s3.model.AmazonS3Exception: The provided token has expired. (Service: Amazon S3; Status Code: 400; Error Code: ExpiredToken)",
    "PERM004": "org.apache.spark.sql.AnalysisException: [INSUFFICIENT_PERMISSIONS] Insufficient privileges: User does not have SELECT on table sales.orders",
    "PERM005": "com.amazonaws.SdkClientException: Unable to load AWS credentials from any provider in the chain",
    "APP002": PY.format(line="return int(x)", exc="ValueError: invalid literal for int() with base 10: 'abc'"),
    "APP003": "java.lang.AssertionError: assertion failed: rows must be sorted\n\tat scala.Predef$.assert(Predef.scala:279)\n\tat com.acme.Etl.run(Etl.scala:10)",
    "APP005": "java.lang.StackOverflowError\n\tat org.apache.spark.sql.catalyst.trees.TreeNode.transformDown(TreeNode.scala:1)",
    "APP006": "java.lang.IllegalArgumentException: requirement failed: threshold must be positive\n\tat scala.Predef$.require(Predef.scala:337)",
    "DRV009": 'org.codehaus.janino.InternalCompilerException: Code of method "processNext()V" of class "GeneratedIterator" grows beyond 64 KB',
    "CFG015": "org.apache.spark.SparkArithmeticException: [DIVIDE_BY_ZERO] Division by zero. SQLSTATE: 22012",
}

Factory = Callable[[], RuleContext]


def ctx(
    b: Any = None, config: ForensicsConfig | None = None, params: dict[str, Any] | None = None, **kw: Any
) -> RuleContext:
    return make_context(make_inputs(b, **kw), config, params)


def text_ctx(text: str) -> RuleContext:
    return ctx(simple_app(failure_text=text, ok=False, attempts=2))


def healthy() -> RuleContext:
    return ctx(simple_app())


# ---------------------------------------------------------------------- scenario helpers
def lost_app(
    reason: str,
    *,
    n_lost: int = 1,
    hosts: list[str] | None = None,
    conf: dict[str, str] | None = None,
    fetch_after: bool = False,
    gc_heavy: bool = False,
) -> EventLogBuilder:
    b = EventLogBuilder(conf=conf)
    hosts = hosts or [f"node-{i}" for i in range(1, n_lost + 3)]
    for i, h in enumerate(hosts, 1):
        b.executor(str(i), host=h)
    b.job(0, [0, 1], at=1500)
    b.stage(0, n=8, at=2000)
    tid = 0
    for i in range(1, n_lost + 1):
        ex = str(i)
        gc = 600 if gc_heavy else 10
        b.task(
            0, tid, index=tid, executor=ex, host=hosts[i - 1], launch=2100, duration=1000, m=metrics(run=1000, gc=gc)
        )
        tid += 1
        b.task(
            0,
            tid,
            index=tid,
            executor=ex,
            host=hosts[i - 1],
            launch=2100,
            duration=1500,
            start_event=True,
            end=executor_lost(ex, reason),
        )
        tid += 1
        b.remove_executor(ex, reason, at=3500 + i)
    for p in range(tid, 8):
        ex = str(len(hosts))
        b.task(0, p, index=p, executor=ex, host=hosts[-1], launch=4000, duration=1000)
    b.stage_end(0, n=8, at=9000)
    if fetch_after:
        b.stage(1, n=2, parents=[0], at=9100)
        b.task(
            1,
            100,
            index=0,
            executor=str(len(hosts)),
            host=hosts[-1],
            launch=9200,
            duration=300,
            end=fetch_failed("1", hosts[0]),
        )
        b.stage_end(
            1,
            n=2,
            at=9800,
            parents=[0],
            sub=9100,
            failure="org.apache.spark.shuffle.FetchFailedException: Failed to connect to node-1:7337",
        )
    b.job_end(0, at=10000)
    b.end(12000)
    return b


def skew_app(
    *,
    kind: str = "data",
    conf: dict[str, str] | None = None,
    sql: int | None = None,
    plan_ops: list[str] | None = None,
    oom: bool = False,
) -> EventLogBuilder:
    """8+ tasks; the slowest is 40 s against a 5 s median. kind: data, input, executor, external, gc."""
    b = EventLogBuilder(conf=conf)
    for i in range(1, 4):
        b.executor(str(i), host=f"node-{i}")
    if sql is not None:
        plan = {
            "nodeName": "AdaptiveSparkPlan",
            "simpleString": "AdaptiveSparkPlan",
            "metrics": [],
            "children": [{"nodeName": n, "simpleString": n, "children": [], "metrics": []} for n in (plan_ops or [])],
        }
        b.sql(sql, at=1400, end=60000, plan=plan, final_plan=plan)
    b.job(0, [0], at=1500, sql=sql)
    b.stage(0, n=10, at=2000, sql=sql)
    for p in range(10):
        slow = p >= 8
        ex = "2" if (kind == "executor" and slow) else str(1 + p % 3)
        dur = 40000 if slow else 5000
        sr = 4000 * MB if (slow and kind == "data") else 100 * MB
        inp = 4000 * MB if (slow and kind == "input") else 100 * MB
        gc = dur * 0.5 if (slow and kind == "gc") else dur * 0.01
        cpu = dur * 1e6 * (0.1 if kind == "external" else 0.9)
        if kind == "input":
            m = metrics(run=dur, gc=gc, cpu_ns=cpu, input_bytes=inp, records=1000)
        else:
            m = metrics(run=dur, gc=gc, cpu_ns=cpu, shuffle_read=sr, records=1000)
        b.task(0, p, index=p, executor=ex, host=f"node-{ex}", launch=2100, duration=dur, m=m)
    if oom:
        b.task(
            0,
            50,
            index=9,
            attempt=1,
            executor="3",
            host="node-3",
            launch=50000,
            duration=3000,
            end=exception_failure(OOM_TRACE),
        )
    b.stage_end(0, n=10, at=55000)
    b.job_end(0, at=56000)
    b.end(60000)
    return b


def stream_ctx(n: int = 8, **kw: Any) -> RuleContext:
    b = EventLogBuilder()
    for i in range(n):
        args = {k: (v(i) if callable(v) else v) for k, v in kw.items()}
        b.stream_progress("q-1", i, at=10000 * (i + 1), **args)
    b.end(10000 * (n + 2))
    return ctx(b)


def platform_ctx(*events: PlatformEvent, b: EventLogBuilder | None = None) -> RuleContext:
    inp = make_inputs(b or simple_app())
    pe = PlatformEvidence()
    for e in events:
        pe._add(e)
    inp.platform = pe
    return make_context(inp)


def pev(kind: str, **kw: Any) -> PlatformEvent:
    return PlatformEvent(
        kw.pop("platform", "kubernetes"),
        kind,
        kw.pop("reason", kind),
        kw.pop("message", f"{kind} event"),
        kw.pop("time_ms", T0 + 3000),
        target=kw.pop("target", "Pod/etl-exec-1"),
        executor_id=kw.pop("executor_id", "1"),
        **kw,
    )


def baseline_summary(model: Any, **changes: Any) -> RunSummary:
    s = summarize(model, label="baseline")
    return s.model_copy(update=changes)


def drift_ctx(base_conf: dict[str, str], cur_conf: dict[str, str]) -> RuleContext:
    base = simple_app(conf=base_conf).model()
    cur = simple_app(conf=cur_conf, failure_text=OOM_TRACE, ok=False)
    return ctx(cur, baseline=summarize(base))


GC_G1_LONG = "\n".join(
    [
        "[2026-12-24T10:00:00.000+0000][0.010s][info][gc] Using G1",
        *[
            f"[2026-12-24T10:00:{i:02d}.000+0000][{i}.000s][info][gc] GC({i}) Pause Full (G1 Compaction Pause) 3990M->3960M(4096M) 2500.0ms"
            for i in range(1, 7)
        ],
    ]
)
GC_FLAGS = "\n".join(
    [
        "[2026-12-24T10:00:00.000+0000][0.010s][info][gc] Using G1",
        *[
            f"[2026-12-24T10:00:{i:02d}.000+0000][{i}.000s][info][gc] GC({i}) Pause Young (Concurrent Start) (G1 Humongous Allocation) 3000M->1000M(4096M) 20.0ms"
            for i in range(1, 15)
        ],
        "[2026-12-24T10:00:20.000+0000][20.000s][info][gc] GC(20) To-space exhausted",
        "[2026-12-24T10:00:21.000+0000][21.000s][info][gc] GC(21) Pause Young (Normal) (G1 Evacuation Pause) 4000M->3900M(4096M) 30.0ms",
    ]
)
GC_ALLOC = "\n".join(
    f"[2026-12-24T10:00:{i:02d}.000+0000][{i}.000s][info][gc] GC({i}) Pause Young (Normal) (G1 Evacuation Pause) 3000M->100M(4096M) 5.0ms"
    for i in range(1, 6)
)
GC_ZGC = "[1.0s][info][gc] Using The Z Garbage Collector\n[10.5s][info][gc] GC(4) Garbage Collection (Allocation Stall) 1200M(60%)->400M(20%)\n[10.6s][info][gc] Allocation Stall (worker) 15.2ms"
GC_FRACTION = "\n".join(
    f"[2026-12-24T10:00:{i:02d}.000+0000][{i}.000s][info][gc] GC({i}) Pause Young (Normal) (G1 Evacuation Pause) 1000M->900M(4096M) 400.0ms"
    for i in range(0, 10)
)


def gc_ctx(text: str, b: EventLogBuilder | None = None, role: str = "executor:1") -> RuleContext:
    return ctx(b or simple_app(), gc={"executor-1-gc.log": text}, **{"gc_role:executor-1-gc.log": role})


def sql_ctx(
    *,
    error: str | None = "boom",
    ops: list[str] | None = None,
    final: list[str] | None = None,
    desc_final: str = "",
    stage_trace: str | None = None,
) -> RuleContext:
    def plan(names: list[str], desc: str = "") -> dict[str, Any]:
        return {
            "nodeName": "AdaptiveSparkPlan",
            "simpleString": "AdaptiveSparkPlan isFinalPlan=true",
            "metrics": [],
            "children": [{"nodeName": n, "simpleString": desc or n, "children": [], "metrics": []} for n in names],
        }

    b = EventLogBuilder()
    b.executor("1")
    b.sql(
        0,
        at=1500,
        end=9000,
        error=error,
        plan=plan(ops or ["SortMergeJoin"]),
        final_plan=plan(final, desc_final) if final else None,
    )
    b.job(0, [0], at=1600, sql=0)
    b.stage(0, n=2, at=2000, sql=0)
    if stage_trace:
        b.task(0, 0, end=exception_failure(stage_trace))
        b.stage_end(0, n=2, at=8000, failure="Job aborted due to stage failure: Task 0 in stage 0.0 failed 1 times")
        b.job_end(0, at=8100, ok=False, message="aborted")
    else:
        b.task(0, 0)
        b.stage_end(0, n=2, at=8000)
        b.job_end(0, at=8100)
    b.end(10000)
    return ctx(b)


def trace_ctx(kind: str) -> RuleContext:
    tr = PipelineTrace(None, "etl")
    tr.nodes["T0001"] = TraceNode("T0001", "source", "source", [], {"file": "job.py", "line": 3}, T0)
    if kind == "construction":
        tr.nodes["T0002"] = TraceNode(
            "T0002",
            "select",
            "select",
            ["T0001"],
            {"file": "job.py", "line": 5},
            T0,
            error={"stage": "construction", "class": "AnalysisException", "message": "[UNRESOLVED_COLUMN] amt"},
        )
    else:
        tr.actions.append(
            ActionRecord(
                "A0001",
                "T0001",
                "count",
                {"file": "job.py", "line": 9},
                T0,
                T0 + 10,
                False,
                {"class": "PythonException", "message": "boom"},
                {"exact": False, "candidates": ["T0001"]},
            )
        )
    return ctx(simple_app(), trace=tr)


def driver_log(text: str) -> RuleContext:
    return ctx(simple_app(), logs={"driver.log": text})


def task_list_app(
    build: Callable[[EventLogBuilder], None],
    *,
    conf: dict[str, str] | None = None,
    ended: bool = True,
    executors: int = 3,
) -> EventLogBuilder:
    b = EventLogBuilder(conf=conf)
    for i in range(1, executors + 1):
        b.executor(str(i), host=f"node-{i}")
    build(b)
    if ended:
        b.end(900000)
    return b


def _job(
    b: EventLogBuilder,
    tasks: Callable[[EventLogBuilder], None],
    *,
    n: int = 4,
    end: int = 9000,
    failure: str | None = None,
    sid: int = 0,
    attempt: int = 0,
    job: int = 0,
    parents: list[int] | None = None,
    start: int = 2000,
) -> None:
    b.job(job, [sid], at=start - 500)
    b.stage(sid, n=n, at=start, attempt=attempt, parents=parents)
    tasks(b)
    b.stage_end(sid, n=n, at=end, failure=failure, attempt=attempt, parents=parents, sub=start)
    b.job_end(job, at=end + 100, ok=failure is None, message=failure or "")


# ---------------------------------------------------------------------- positive scenarios
def _mem006() -> RuleContext:
    em = {"JVMHeapMemory": 0.95 * 4 * GB}
    return ctx(
        task_list_app(
            lambda b: _job(
                b,
                lambda b: (
                    b.task(0, 0, exec_metrics=em),
                    b.task(0, 1, end=exception_failure("java.lang.RuntimeException: x"), exec_metrics=em),
                ),
            )
        )
    )


def _mem007() -> RuleContext:
    em = {"JVMHeapMemory": 3 * GB, "ProcessTreeJVMRSSMemory": 4.5 * GB, "ProcessTreePythonRSSMemory": 0.6 * GB}
    return ctx(task_list_app(lambda b: _job(b, lambda b: b.task(0, 0, exec_metrics=em))))


def _mem008() -> RuleContext:
    return ctx(
        task_list_app(
            lambda b: _job(
                b, lambda b: [b.task(0, i, m=metrics(input_bytes=800 * MB, spill_disk=600 * MB)) for i in range(4)]
            )
        )
    )


def _mem011() -> RuleContext:
    def build(b: EventLogBuilder) -> None:
        b.job(0, list(range(8)), at=1000)
        for s in range(8):
            start = 2000 + s * 600000
            b.stage(s, n=1, at=start, executor_peaks={"1": {"JVMHeapMemory": (1 + s) * 300 * MB}})
            b.task(s, s, launch=start + 100)
            b.stage_end(s, n=1, at=start + 500000, sub=start)
        b.job_end(0, at=5_000_000)

    b = EventLogBuilder()
    b.executor("1")
    build(b)
    b.end(5_000_100)
    return ctx(b)


def _mem012() -> RuleContext:
    b = EventLogBuilder()
    b.executor("1")
    plan = {
        "nodeName": "BroadcastExchange",
        "simpleString": "BroadcastExchange",
        "children": [],
        "metrics": [{"name": "data size", "accumulatorId": 101, "metricType": "size"}],
    }
    b.sql(0, at=1500, plan=plan)
    b.add(
        {
            "Event": "org.apache.spark.sql.execution.ui.SparkListenerDriverAccumUpdates",
            "executionId": 0,
            "accumUpdates": [[101, 2 * GB]],
        }
    )
    b.end(9000)
    return ctx(b)


def _mem013() -> RuleContext:
    em = {"OnHeapStorageMemory": 1.95 * GB, "JVMHeapMemory": 3 * GB}
    return ctx(task_list_app(lambda b: _job(b, lambda b: b.task(0, 0, exec_metrics=em))))


def _exec_lost(reason: str, **kw: Any) -> Factory:
    return lambda: ctx(lost_app(reason, **kw))


def _exec005() -> RuleContext:
    return ctx(
        lost_app(
            "Container killed by YARN for exceeding physical memory limits",
            n_lost=3,
            hosts=["node-1", "node-2", "node-3", "node-4"],
        )
    )


def _exec006() -> RuleContext:
    return ctx(
        lost_app(
            "Executor heartbeat timed out after 125000 ms",
            n_lost=3,
            hosts=["node-2", "node-2", "node-2", "node-1", "node-3"],
        )
    )


def _exec009() -> RuleContext:
    return ctx(task_list_app(lambda b: (_job(b, lambda b: b.task(0, 0)), b.exclude_executor("2", at=5000))))


def _exec010() -> RuleContext:
    b = EventLogBuilder()
    b.job(0, [0], at=1500)
    b.stage(0, n=4, at=2000)
    b.add({"Event": "SparkListenerUnschedulableTaskSetAdded", "stageId": 0, "stageAttemptId": 0})
    return ctx(b)


def _exec011() -> RuleContext:
    b = EventLogBuilder()
    b.executor("1", at=200000)
    _job(b, lambda b: b.task(0, 0, launch=201000), start=200500, end=210000)
    b.end(220000)
    return ctx(b)


def _exec016() -> RuleContext:
    return ctx(
        lost_app("Remote RPC client disassociated. Likely due to containers exceeding thresholds", gc_heavy=True)
    )


def _drv003() -> RuleContext:
    return ctx(task_list_app(lambda b: _job(b, lambda b: [b.task(0, i, m=metrics(result=200 * MB)) for i in range(4)])))


def _drv004() -> RuleContext:
    b = EventLogBuilder()
    b.executor("1")
    b.job(0, [0], at=1500)
    b.stage(0, n=4, at=2000)
    b.task(0, 0)
    return ctx(b)


def _drv007() -> RuleContext:
    return ctx(
        task_list_app(
            lambda b: (
                _job(b, lambda b: b.task(0, 0))
                or b.add(
                    {
                        "Event": "SparkListenerStageExecutorMetrics",
                        "Executor ID": "driver",
                        "Stage ID": 0,
                        "Stage Attempt ID": 0,
                        "Executor Metrics": {"MajorGCTime": 90000, "JVMHeapMemory": GB},
                    }
                )
            )
        )
    )


def _stg_fail(failure: str, **kw: Any) -> Factory:
    return lambda: ctx(
        task_list_app(
            lambda b: _job(
                b, lambda b: b.task(0, 0, end=exception_failure("java.lang.RuntimeException: x")), failure=failure, **kw
            )
        )
    )


def _stg002() -> RuleContext:
    def build(b: EventLogBuilder) -> None:
        b.job(0, [0], at=1500)
        for att in (0, 1):
            b.stage(0, n=2, attempt=att, at=2000 + att * 10000)
            b.task(
                0,
                att * 10,
                stage_attempt=att,
                launch=2100 + att * 10000,
                end=fetch_failed("1", "node-1") if att == 0 else None,
            )
            b.stage_end(
                0,
                n=2,
                attempt=att,
                at=9000 + att * 10000,
                sub=2000 + att * 10000,
                failure="org.apache.spark.shuffle.FetchFailedException: x" if att == 0 else None,
            )
        b.job_end(0, at=30000)

    return ctx(task_list_app(build))


def _stg005() -> RuleContext:
    def build(b: EventLogBuilder) -> None:
        b.job(0, [0, 1], at=1500)
        b.stage(0, n=2, at=2000)
        for a in range(4):
            b.task(
                0, a, index=0, attempt=a, launch=2100 + a * 100, end=exception_failure("java.lang.RuntimeException: x")
            )
        b.stage_end(0, n=2, at=9000, failure="Job aborted due to stage failure: Task 0 in stage 0.0 failed 4 times")
        b.job_end(0, at=9100, ok=False, message="aborted")

    b = task_list_app(build)
    for e in b.events:
        if e.get("Event") == "SparkListenerJobStart":
            e["Stage Infos"][1]["Parent IDs"] = [0]
    return ctx(b)


def _stg006() -> RuleContext:
    def build(b: EventLogBuilder) -> None:
        b.job(0, [0], at=1000)
        b.stage(0, n=1, at=2000)
        b.task(0, 0, launch=2100, end=fetch_failed("1", "node-1"))
        b.stage_end(0, n=1, at=32000, sub=2000, failure="FetchFailed")
        b.stage(0, attempt=1, n=1, at=40000)
        b.task(0, 1, stage_attempt=1, launch=40100, duration=100000)
        b.stage_end(0, attempt=1, n=1, at=160000, sub=40000)
        b.job_end(0, at=160100)

    return ctx(task_list_app(build))


def _stg007() -> RuleContext:
    return ctx(task_list_app(lambda b: _job(b, lambda b: b.task(0, 0, launch=200000), end=210000)))


def _stg008() -> RuleContext:
    def tasks(b: EventLogBuilder) -> None:
        for p in range(4):
            b.task(
                0,
                p,
                index=p,
                executor=str(1 + p % 2),
                host=f"node-{1 + p % 2}",
                end=exception_failure("java.lang.RuntimeException: bad config"),
            )

    return ctx(task_list_app(lambda b: _job(b, tasks)))


def _task001() -> RuleContext:
    def tasks(b: EventLogBuilder) -> None:
        for i in range(25):
            b.task(
                0,
                i,
                index=i % 4,
                attempt=i // 4,
                launch=2100 + i * 1000,
                duration=500,
                end=exception_failure("java.lang.RuntimeException: x"),
            )

    return ctx(task_list_app(lambda b: _job(b, tasks, end=40000)))


def _task003() -> RuleContext:
    def tasks(b: EventLogBuilder) -> None:
        for a in range(3):
            b.task(
                0,
                a,
                index=0,
                attempt=a,
                executor=str(a + 1),
                host=f"node-{a + 1}",
                end=exception_failure("java.lang.RuntimeException: same"),
            )

    return ctx(task_list_app(lambda b: _job(b, tasks)))


def _task004() -> RuleContext:
    def tasks(b: EventLogBuilder) -> None:
        for p in range(4):
            b.task(0, p, index=p, executor="1", end=exception_failure("java.io.IOException: disk error"))
            b.task(0, 10 + p, index=p, attempt=1, executor="2", host="node-2")

    return ctx(task_list_app(lambda b: _job(b, tasks)))


def _spec(kill: bool) -> Factory:
    def tasks(b: EventLogBuilder) -> None:
        b.task(0, 0, index=0, duration=9000)
        b.task(
            0,
            1,
            index=0,
            attempt=1,
            speculative=True,
            duration=2000,
            executor="2",
            host="node-2",
            end={"Reason": "TaskKilled", "Kill Reason": "another attempt succeeded"} if kill else None,
            killed=kill,
        )

    return lambda: ctx(task_list_app(lambda b: _job(b, tasks)))


def _task_m(**kw: Any) -> Factory:
    return lambda: ctx(task_list_app(lambda b: _job(b, lambda b: [b.task(0, i, m=metrics(**kw)) for i in range(4)])))


def _task008() -> RuleContext:
    def tasks(b: EventLogBuilder) -> None:
        for i in range(5):
            b.task(0, i, m=metrics(result=200 * MB if i == 0 else 1 * MB))

    return ctx(task_list_app(lambda b: _job(b, tasks, n=5)))


def _task010() -> RuleContext:
    def tasks(b: EventLogBuilder) -> None:
        for i in range(60):
            b.task(0, i, locality="ANY" if i < 40 else "NODE_LOCAL", m=metrics(input_bytes=10 * MB))

    return ctx(task_list_app(lambda b: _job(b, tasks, n=60)))


def _task_reason(end: dict[str, Any], **kw: Any) -> Factory:
    return lambda: ctx(task_list_app(lambda b: _job(b, lambda b: b.task(0, 0, end=end, **kw))))


def _gc006() -> RuleContext:
    b = lost_app("Executor heartbeat timed out after 125000 ms")
    rm = next(e["Timestamp"] for e in b.events if e["Event"] == "SparkListenerExecutorRemoved")
    from datetime import datetime, timezone

    ts = datetime.fromtimestamp((rm - 60000) / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
    text = f"[{ts}][100.000s][info][gc] GC(9) Pause Full (G1 Compaction Pause) 3990M->3960M(4096M) 30000.0ms"
    return gc_ctx(text, b=b, role="executor:1")


def _shf001() -> RuleContext:
    return ctx(lost_app("Container killed by YARN for exceeding physical memory limits", fetch_after=True))


def _shf_live(msg: str = "") -> Factory:
    return lambda: ctx(
        task_list_app(
            lambda b: _job(
                b, lambda b: b.task(0, 0, executor="3", host="node-3", end=fetch_failed("1", "node-1", msg=msg))
            )
        )
    )


def _shf008() -> RuleContext:
    def build(b: EventLogBuilder) -> None:
        b.job(0, [1], at=1000)
        for att in (0, 1):
            b.stage(1, attempt=att, n=1, at=2000 + att * 5000)
            b.task(1, att, stage_attempt=att, launch=2100 + att * 5000, end=fetch_failed("1", "node-1", shuffle=7))
            b.stage_end(1, attempt=att, n=1, at=4000 + att * 5000, sub=2000 + att * 5000, failure="FetchFailed")
        b.job_end(0, at=20000, ok=False, message="x")

    return ctx(task_list_app(build))


def _shf007() -> RuleContext:
    def tasks(b: EventLogBuilder) -> None:
        for i in range(10):
            b.task(0, i, m=metrics(shuffle_read=3 * GB if i == 0 else 100 * MB))

    return ctx(task_list_app(lambda b: _job(b, tasks, n=10)))


def _shf012() -> RuleContext:
    def tasks(b: EventLogBuilder) -> None:
        for i in range(2000):
            b.task(0, i, m=metrics(shuffle_read=100 * 1024), start_event=False)

    return ctx(task_list_app(lambda b: _job(b, tasks, n=2000)))


def _shf013() -> RuleContext:
    return ctx(
        lost_app(
            "Executor killed by driver.",
            fetch_after=True,
            conf={
                "spark.dynamicAllocation.enabled": "true",
                "spark.dynamicAllocation.shuffleTracking.enabled": "false",
                "spark.shuffle.service.enabled": "false",
            },
        )
    )


def _skew006() -> RuleContext:
    return ctx(
        simple_app(),
        profiles=[
            {
                "dataset": "orders",
                "column": "customer_id",
                "total": 1000,
                "null_count": 10,
                "top_keys": [["c1", 500], ["c2", 20]],
            }
        ],
    )


def _dq011() -> RuleContext:
    return ctx(
        simple_app(),
        contract_results=[
            {
                "dataset": "orders",
                "sample_size": 1000,
                "sampled": True,
                "violations": [{"column": "amount", "rule": "below-min", "count": 3, "sample_size": 1000}],
            }
        ],
    )


def _dq012() -> RuleContext:
    return ctx(
        simple_app(),
        schema_diffs=[{"dataset": "orders", "diff": {"removed": {"amount": "double"}, "type_changed": {}}}],
    )


def _dq013() -> RuleContext:
    return ctx(
        simple_app(),
        profiles=[
            {"dataset": "orders", "column": "order_id", "total": 1000, "duplicate_count": 12, "expected_unique": True}
        ],
    )


def _dep_jars(*jars: str) -> Factory:
    return lambda: ctx(simple_app().classpath(list(jars)))


def _snap(**roles: dict[str, Any]) -> Factory:
    return lambda: ctx(simple_app(), env_snapshots=roles)


def _stream_fail() -> RuleContext:
    b = EventLogBuilder()
    b.stream_progress("q-1", 0, at=10000)
    b.stream_terminated(
        "q-1", "org.apache.spark.sql.streaming.StreamingQueryException: [STREAM_FAILED] Query terminated with exception"
    )
    b.end(30000)
    return ctx(b)


def _str011() -> RuleContext:
    b = EventLogBuilder()
    for i, run in enumerate(["r1", "r2", "r3"]):
        b.stream_progress("q-1", i, at=10000 * (i + 1), run_id=run)
    b.end(60000)
    return ctx(b)


def _perf_baseline(**changes: Any) -> Factory:
    def f() -> RuleContext:
        cur = task_list_app(lambda b: _job(b, lambda b: b.task(0, 0, duration=1000), end=600000))
        base = summarize(cur.model(), label="baseline")
        upd: dict[str, Any] = {}
        if "duration_ms" in changes:
            upd["duration_ms"] = changes["duration_ms"]
        if "stage_ms" in changes:
            upd["stage_summaries"] = {
                k: v.model_copy(update={"duration_ms": changes["stage_ms"]}) for k, v in base.stage_summaries.items()
            }
        return ctx(cur, baseline=base.model_copy(update=upd))

    return f


def _perf002() -> RuleContext:
    def build(b: EventLogBuilder) -> None:
        _job(b, lambda b: b.task(0, 0), end=5000)
        _job(b, lambda b: b.task(1, 1, launch=700100), sid=1, job=1, start=700000, end=710000)

    return ctx(task_list_app(build))


def _perf003() -> RuleContext:
    return ctx(task_list_app(lambda b: _job(b, lambda b: b.task(0, 0, duration=800000), end=850000)))


def _perf004() -> RuleContext:
    b = EventLogBuilder()
    for i in range(1, 5):
        b.executor(str(i), cores=8)
    _job(b, lambda b: b.task(0, 0, duration=1000), end=7_000_000)
    b.end(7_200_000)
    return ctx(b)


def _perf005() -> RuleContext:
    cur = task_list_app(lambda b: _job(b, lambda b: b.task(0, 0), end=1_000_000))
    m = cur.model()
    fp = workload_fingerprint(m)
    hist = [
        RunSummary(workload_fingerprint=fp, duration_ms=100000.0 + i * 1000, tasks=10, failed_tasks=0) for i in range(6)
    ]
    return ctx(cur, history=hist)


def _perf007() -> RuleContext:
    b = EventLogBuilder()
    b.executor("1", cores=4)
    b.job(0, [0], at=1500)
    b.stage(0, n=400, at=2000)
    b.task(0, 0)
    b.stage_end(0, n=400, at=900000)
    b.job_end(0, at=900100)
    b.end(910000)
    return ctx(b)


def _perf008() -> RuleContext:
    cur = simple_app(failure_text="java.lang.RuntimeException: x", attempts=3)
    fp = workload_fingerprint(cur.model())
    hist = [RunSummary(workload_fingerprint=fp, duration_ms=10000.0, tasks=100, failed_tasks=0) for _ in range(6)]
    return ctx(cur, history=hist)


def _app001() -> RuleContext:
    inp = make_inputs(simple_app())
    inp.user_exceptions.append(
        UserException(
            'Traceback (most recent call last):\n  File "/home/etl/job.py", line 40, in main\n    total = rows[0]["amount"]\nKeyError: \'amount\'',
            scope="driver",
        )
    )
    return make_context(inp)


def _app004() -> RuleContext:
    b = EventLogBuilder()
    inp = make_inputs(b)
    inp.user_exceptions.append(
        UserException("java.lang.IllegalArgumentException: missing --date argument", scope="driver")
    )
    return make_context(inp)


def _app007() -> RuleContext:
    return text_ctx(
        'Traceback (most recent call last):\n  File "/home/etl/job.py", line 9, in <module>\n    sys.exit(3)\nSystemExit: 3'
    )


def _evd002() -> RuleContext:
    b = simple_app()
    from wisen_sparkforensics.eventlogs.parser import ForensicEventLogParser

    m = ForensicEventLogParser().parse([*b.lines(), b"{bad json"], ParseDiagnostics())
    return ctx(m)


def _evd003() -> RuleContext:
    return ctx(simple_app().add({"Event": "com.vendor.CustomListenerEvent", "x": 1}))


def _evd004() -> RuleContext:
    b = simple_app(tasks=6)
    launches = {
        e["Task Info"]["Task ID"]: e["Task Info"]["Launch Time"]
        for e in b.events
        if e.get("Event") == "SparkListenerTaskEnd"
    }
    from datetime import datetime, timezone

    lines = []
    for tid, t in launches.items():
        ts = datetime.fromtimestamp((t + 30000) / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S,%f")[:-3]
        lines.append(f"{ts} INFO Executor: Running task 0.0 in stage 0.0 (TID {tid})")
    return ctx(b, logs={"executor-1-stderr.log": "\n".join(lines)})


def _evd007() -> RuleContext:
    huge = "java.lang.RuntimeException: " + "x" * 30000
    return text_ctx(huge)


def _evd008() -> RuleContext:
    cfg = ForensicsConfig(limits=Limits(max_task_failures=1))
    b = simple_app(failure_text="java.lang.RuntimeException: x", attempts=3)
    return ctx(b.model(cfg), config=cfg)


def _evd009() -> RuleContext:
    cfg = ForensicsConfig(limits=Limits(max_events=10))
    return ctx(simple_app().model(cfg), config=cfg)


POSITIVE: dict[str, Factory] = {
    **{rid: (lambda t=t: text_ctx(t)) for rid, t in TEXTS.items()},
    "MEM004": _exec_lost(
        "Container killed by YARN for exceeding physical memory limits. 9.2 GB of 9 GB physical memory used."
    ),
    "MEM006": _mem006,
    "MEM007": _mem007,
    "MEM008": _mem008,
    "MEM009": lambda: ctx(skew_app(oom=True)),
    "MEM011": _mem011,
    "MEM012": _mem012,
    "MEM013": _mem013,
    "MEM014": lambda: ctx(
        simple_app(conf={"spark.executor.memory": "2g", "spark.executor.cores": "4"}, failure_text=OOM_TRACE, ok=False)
    ),
    "MEM015": lambda: ctx(simple_app(conf={"spark.memory.fraction": "0.3"}, failure_text=OOM_TRACE, ok=False)),
    "EXEC001": _exec_lost("Container killed by YARN for exceeding physical memory limits"),
    "EXEC002": _exec_lost("Executor heartbeat timed out after 125000 ms"),
    "EXEC003": _exec_lost(
        "Container from a bad node: container_1_0002 on host: node-1. Exit status: 137. Diagnostics: Killed"
    ),
    "EXEC004": _exec_lost("Command exited with code 52"),
    "EXEC005": _exec005,
    "EXEC006": _exec006,
    "EXEC007": _exec_lost("Executor decommission: worker decommissioned"),
    "EXEC008": _exec_lost("Executor killed by driver.", conf={"spark.dynamicAllocation.enabled": "true"}),
    "EXEC009": _exec009,
    "EXEC010": _exec010,
    "EXEC011": _exec011,
    "EXEC014": _exec_lost("The executor with id 1 exited with exit code 134 (crashed)"),
    "EXEC015": _exec_lost("The executor with id 1 exited with exit code 143"),
    "EXEC016": _exec016,
    "INFRA001": lambda: platform_ctx(pev("oom-killed", reason="OOMKilled", exit_code=137)),
    "INFRA002": lambda: platform_ctx(pev("evicted", reason="Evicted")),
    "INFRA003": lambda: platform_ctx(pev("node-not-ready", reason="NodeNotReady")),
    "INFRA004": lambda: platform_ctx(pev("quota-exceeded", reason="ExceededQuota")),
    "INFRA005": lambda: platform_ctx(pev("disk-pressure", reason="NodeHasDiskPressure")),
    "INFRA006": lambda: platform_ctx(
        pev("cpu-throttling", reason="CPUThrottlingHigh", attributes={"throttled_ratio": 0.6})
    ),
    "INFRA007": lambda: platform_ctx(pev("preempted", reason="Preempting")),
    "INFRA008": lambda: platform_ctx(pev("image-pull-failed", reason="ErrImagePull")),
    "INFRA009": lambda: platform_ctx(
        pev("scheduling-failed", reason="FailedScheduling", message="0/3 nodes are available: 3 Insufficient memory.")
    ),
    "INFRA010": lambda: platform_ctx(pev("yarn-killed-by-am", platform="yarn", reason="exit -105", exit_code=-105)),
    "INFRA011": lambda: platform_ctx(pev("storage-unavailable", platform="databricks", reason="DBFS_DOWN")),
    "INFRA012": lambda: platform_ctx(pev("network-partition", reason="NetworkUnavailable")),
    "INFRA013": lambda: platform_ctx(pev("scale-down", reason="ScaleDown")),
    "INFRA014": lambda: platform_ctx(
        pev("oom-killed", reason="OOMKilled", executor_id=None, target="Pod/etl-driver", attributes={"role": "driver"})
    ),
    "DRV001": lambda: driver_log(
        "24/12/24 10:00:00 ERROR Utils: Uncaught exception in thread main\njava.lang.OutOfMemoryError: Java heap space\n\tat java.util.Arrays.copyOf(Arrays.java:3236)"
    ),
    "DRV003": _drv003,
    "DRV004": _drv004,
    "DRV005": lambda: driver_log(
        "24/12/24 10:00:00 WARN AsyncEventQueue: Dropped 1500 events from appStatus since the application started."
    ),
    "DRV007": _drv007,
    "DRV012": lambda: driver_log(
        "24/12/24 10:00:00 WARN NettyRpcEnv: Futures timed out after [120 seconds]\n24/12/24 10:01:00 WARN NettyRpcEnv: Futures timed out after [120 seconds]"
    ),
    "STG001": lambda: ctx(simple_app(failure_text="java.lang.RuntimeException: x", ok=False)),
    "STG002": _stg002,
    "STG003": _stg_fail(
        "Job aborted due to stage failure: ShuffleMapStage 0 (count) has failed the maximum allowable number of times: 4."
    ),
    "STG004": _stg_fail("Job 0 cancelled because SparkContext was shut down"),
    "STG005": _stg005,
    "STG006": _stg006,
    "STG007": _stg007,
    "STG008": _stg008,
    "STG009": lambda: ctx(simple_app(failure_text="java.lang.RuntimeException: x", ok=False)),
    "TASK001": _task001,
    "TASK002": lambda: ctx(simple_app(failure_text="java.lang.RuntimeException: bad row", ok=False, attempts=2)),
    "TASK003": _task003,
    "TASK004": _task004,
    "TASK005": lambda: ctx(skew_app()),
    "TASK006": _spec(False),
    "TASK007": _spec(True),
    "TASK008": _task008,
    "TASK009": _task_m(run=30000, deser=10000),
    "TASK010": _task010,
    "TASK011": _task_reason({"Reason": "TaskCommitDenied", "Job ID": 0, "Partition ID": 0, "Attempt Number": 1}),
    "TASK012": _task_reason({"Reason": "TaskResultLost"}),
    "TASK013": _task_reason({"Reason": "TaskKilled", "Kill Reason": "Stage cancelled"}, killed=True),
    "GC001": _task_m(run=100000, gc=30000),
    "GC002": lambda: gc_ctx(GC_G1_LONG),
    "GC003": lambda: gc_ctx(GC_G1_LONG),
    "GC004": lambda: gc_ctx(GC_G1_LONG),
    "GC005": lambda: gc_ctx(GC_G1_LONG),
    "GC006": _gc006,
    "GC007": lambda: gc_ctx(GC_FLAGS),
    "GC008": lambda: gc_ctx(GC_FLAGS),
    "GC009": lambda: gc_ctx(GC_ALLOC),
    "GC010": lambda: gc_ctx(GC_ZGC),
    "GC011": lambda: gc_ctx(GC_FRACTION),
    "SHF001": _shf001,
    "SHF002": _shf_live(),
    "SHF005": _task_m(run=100000, shuffle_read=GB, fetch_wait=50000),
    "SHF006": _task_m(run=100000, shuffle_write=GB, write_time_ns=60000 * 1e6),
    "SHF007": _shf007,
    "SHF008": _shf008,
    "SHF010": _shf_live("org.apache.spark.shuffle.FetchFailedException: Connection refused: node-1/10.0.0.1:7337"),
    "SHF011": _task_m(shuffle_read=2 * GB),
    "SHF012": _shf012,
    "SHF013": _shf013,
    "SKEW001": lambda: ctx(skew_app()),
    "SKEW002": lambda: ctx(skew_app(kind="input")),
    "SKEW003": lambda: ctx(skew_app(kind="executor")),
    "SKEW004": lambda: ctx(skew_app(sql=0, plan_ops=["SortMergeJoin"], conf={"spark.sql.adaptive.enabled": "false"})),
    "SKEW005": lambda: ctx(skew_app(sql=0, plan_ops=["HashAggregate"])),
    "SKEW006": _skew006,
    "SKEW007": lambda: ctx(skew_app(kind="external")),
    "SKEW008": lambda: ctx(skew_app(kind="gc")),
    "SKEW009": lambda: sql_ctx(error=None, final=["AQEShuffleRead"], desc_final="AQEShuffleRead coalesced and skewed"),
    "DQ011": _dq011,
    "DQ012": _dq012,
    "DQ013": _dq013,
    "DQ014": lambda: text_ctx(TEXTS["DQ003"]),
    "SER008": lambda: driver_log(
        "24/12/24 10:00:00 WARN DAGScheduler: Broadcasting large task binary with size 12.3 MiB"
    ),
    "DEP004": _dep_jars("delta-spark_2.12-3.2.0.jar"),
    "DEP005": _dep_jars("jackson-databind-2.15.2.jar", "jackson-databind-2.17.0.jar"),
    "DEP007": _snap(driver={"python": "3.11.9", "packages": {"pyspark": "3.5.1"}}),
    "DEP008": _snap(driver={"python": "3.11.9", "packages": {"pandas": "1.5.3"}}),
    "DEP009": lambda: ctx(EventLogBuilder(java="11.0.21").end()),
    "DEP011": _snap(
        driver={"python": "3.11.9", "packages": {"numpy": "1.26.4"}},
        **{"executor:1": {"python": "3.11.9", "packages": {"numpy": "2.0.0"}}},
    ),
    "DEP012": _snap(
        baseline={"python": "3.11.9", "packages": {"pyarrow": "14.0.0"}},
        current={"python": "3.11.9", "packages": {"pyarrow": "17.0.0"}},
    ),
    "STR001": _stream_fail,
    "STR002": lambda: stream_ctx(8, in_rps=100, out_rps=50),
    "STR003": lambda: _stall_ctx(),
    "STR004": lambda: stream_ctx(12, state_rows=lambda i: 100 * (i + 1)),
    "STR005": lambda: stream_ctx(8, watermark="2026-12-24T10:00:00.000Z"),
    "STR011": _str011,
    "STR012": lambda: stream_ctx(8, trigger_ms=lambda i: 100 * 2**i),
    "STR013": lambda: stream_ctx(6, state_rows=100, dropped=5),
    "STR014": lambda: stream_ctx(8, in_rps=100, out_rps=50),
    "STR015": lambda: stream_ctx(6, durations={"triggerExecution": 1000, "getBatch": 800, "addBatch": 100}),
    "STR016": lambda: stream_ctx(
        6, source_metrics={"maxOffsetsBehindLatest": "50000", "avgOffsetsBehindLatest": "20000"}
    ),
    "SQL001": lambda: sql_ctx(),
    "SQL007": lambda: sql_ctx(final=["BroadcastNestedLoopJoin"]),
    "SQL008": lambda: sql_ctx(ops=["Project"] * 320),
    "SQL013": lambda: sql_ctx(error=None, ops=["SortMergeJoin"], final=["BroadcastHashJoin"]),
    "SQL015": lambda: sql_ctx(error=None, stage_trace=OOM_TRACE),
    "CFG001": lambda: drift_ctx(
        {"spark.sql.files.maxPartitionBytes": "128m"}, {"spark.sql.files.maxPartitionBytes": "1g"}
    ),
    "CFG002": lambda: ctx(simple_app(conf={"spark.yarn.executor.memoryOverhead": "1024"})),
    "CFG003": lambda: ctx(
        simple_app(conf={"spark.sql.adaptive.enabled": "false", "spark.sql.adaptive.skewJoin.enabled": "true"})
    ),
    "CFG004": lambda: ctx(
        simple_app(conf={"spark.executor.heartbeatInterval": "200s", "spark.network.timeout": "120s"})
    ),
    "CFG005": lambda: ctx(simple_app(conf={"spark.driver.maxResultSize": "0"}, failure_text=OOM_TRACE, ok=False)),
    "CFG006": lambda: ctx(
        lost_app("Container killed", conf={"spark.task.maxFailures": "1"}).job_end(1, at=11000, ok=False, message="x")
    ),
    "CFG007": lambda: ctx(
        lost_app(
            "Container killed by YARN for exceeding physical memory limits",
            conf={"spark.executor.memoryOverhead": "200m"},
        )
    ),
    "CFG008": lambda: ctx(skew_app(conf={"spark.sql.adaptive.enabled": "false"})),
    "CFG009": lambda: ctx(simple_app(conf={"spark.memory.offHeap.enabled": "true"})),
    "CFG010": lambda: drift_ctx({"spark.sql.autoBroadcastJoinThreshold": "-1"}, {}),
    "CFG011": lambda: drift_ctx({"spark.master": "yarn"}, {"spark.master": "k8s://https://api:6443"}),
    "CFG012": lambda: drift_ctx({"spark.executor.memory": "8g"}, {"spark.executor.memory": "4g"}),
    "CFG013": lambda: drift_ctx({"spark.sql.shuffle.partitions": "2000"}, {"spark.sql.shuffle.partitions": "200"}),
    "CFG014": lambda: drift_ctx(
        {"spark.serializer": "org.apache.spark.serializer.KryoSerializer"},
        {"spark.serializer": "org.apache.spark.serializer.JavaSerializer"},
    ),
    "NET004": lambda: ctx(
        simple_app(),
        logs={
            "executor-1.log": "24/12/24 10:00:00 WARN RetryingBlockTransferor: Failed to fetch block shuffle_0_1_2\n24/12/24 10:00:05 ERROR OneForOneBlockFetcher: Failed to fetch block shuffle_0_1_3"
        },
    ),
    "NET005": lambda: ctx(_net005()),
    "PERF001": _perf_baseline(duration_ms=100000.0),
    "PERF002": _perf002,
    "PERF003": _perf003,
    "PERF004": _perf004,
    "PERF005": _perf005,
    "PERF006": _perf_baseline(stage_ms=60000.0),
    "PERF007": _perf007,
    "PERF008": _perf008,
    "APP001": _app001,
    "APP004": _app004,
    "APP007": _app007,
    "EVD001": _drv004,
    "EVD002": _evd002,
    "EVD003": _evd003,
    "EVD004": _evd004,
    "EVD005": _exec_lost("Container killed"),
    "EVD006": healthy,
    "EVD007": _evd007,
    "EVD008": _evd008,
    "EVD009": _evd009,
    "TRC001": lambda: trace_ctx("action"),
    "TRC002": lambda: trace_ctx("construction"),
}


def _stall_ctx() -> RuleContext:
    b = EventLogBuilder()
    times = [10000 * (i + 1) for i in range(7)] + [400000]
    for i, t in enumerate(times):
        b.stream_progress("q-1", i, at=t)
    b.end(500000)
    return ctx(b)


def _net005() -> EventLogBuilder:
    def tasks(b: EventLogBuilder) -> None:
        for i in range(3):
            b.task(
                0,
                i,
                index=i,
                executor=str(i + 1),
                host=f"node-{i + 1}",
                launch=2100 + i * 100,
                end=exception_failure("java.net.SocketTimeoutException: Read timed out"),
            )

    return task_list_app(lambda b: _job(b, tasks))


# ---------------------------------------------------------------------- targeted negatives
NEGATIVE: dict[str, Factory] = {
    "MEM001": lambda: text_ctx(TEXTS["MEM002"]),  # GC overhead is not heap-space OOM
    "MEM002": lambda: text_ctx(OOM_TRACE),
    "EXEC001": _exec_lost("Executor decommission: worker decommissioned"),
    "EXEC003": _exec_lost("Container killed by YARN for exceeding physical memory limits. Exit status: 137"),
    "EXEC007": _exec_lost("Container killed by YARN for exceeding physical memory limits"),
    "EXEC008": _exec_lost("Executor killed by driver."),  # no dynamic allocation: not explained as expected
    "SHF001": _shf_live(),
    "SHF002": _shf001,
    "SKEW001": lambda: ctx(skew_app(kind="executor")),
    "SKEW003": lambda: ctx(skew_app()),
    "SKEW007": lambda: ctx(skew_app()),
    "STR004": lambda: stream_ctx(8, state_rows=lambda i: 100 * (i + 1)),  # too few batches
    "STR002": lambda: stream_ctx(8, in_rps=50, out_rps=100),
    "APP001": lambda: text_ctx(TEXTS["APP002"]),  # executor UDF failures belong to APP002
    "DRV001": lambda: text_ctx(OOM_TRACE),  # executor OOM in a task is not a driver OOM
    "TASK004": _task003,
    "PERF001": _perf_baseline(duration_ms=850000.0),
    "CFG012": lambda: drift_ctx({"spark.executor.memory": "4g"}, {"spark.executor.memory": "4g"}),
    "DEP009": lambda: ctx(EventLogBuilder(java="17.0.10").end()),
    "STG008": lambda: ctx(simple_app(failure_text="java.lang.RuntimeException: x", attempts=2)),
}


def run_rule(rule_id: str, c: RuleContext) -> list[Any]:
    rule = REGISTRY.get(rule_id)
    assert rule is not None, rule_id
    findings, traces = RuleEngine([rule]).run(c)
    assert traces[0].status != "error", traces[0].reason
    return findings


def test_every_rule_has_a_positive_case() -> None:
    missing = sorted(set(REGISTRY.ids()) - set(POSITIVE))
    assert not missing, f"rules without a positive scenario: {missing}"
    assert len(REGISTRY) >= 150


@pytest.mark.parametrize("rule_id", sorted(POSITIVE))
def test_rule_fires(rule_id: str) -> None:
    findings = run_rule(rule_id, POSITIVE[rule_id]())
    assert findings, f"{rule_id} did not fire on its positive scenario"
    for f in findings:
        assert f.rule_id == rule_id
        assert 0 <= f.confidence <= 1
        assert f.summary


@pytest.mark.parametrize("rule_id", sorted(REGISTRY.ids()))
def test_rule_silent_on_healthy_run(rule_id: str) -> None:
    if rule_id in ("EVD006",):  # "no failure observed" is meant to fire here
        return
    assert not run_rule(rule_id, healthy()), f"{rule_id} fired on a healthy run (false positive)"


@pytest.mark.parametrize("rule_id", sorted(NEGATIVE))
def test_rule_silent_on_lookalike(rule_id: str) -> None:
    assert not run_rule(rule_id, NEGATIVE[rule_id]()), f"{rule_id} fired on its look-alike negative case"


def test_findings_cite_existing_evidence() -> None:
    for rid in ("MEM001", "EXEC001", "SHF001", "SKEW001", "STR002", "INFRA001", "GC002", "DRV001"):
        c = POSITIVE[rid]()
        for f in run_rule(rid, c):
            assert f.evidence_ids, rid
            for e in f.evidence_ids:
                assert c.store.get(e) is not None, (rid, e)


def test_rule_metadata_complete() -> None:
    for r in REGISTRY:
        s = r.spec
        assert s.description and s.name
        if s.role.value in ("cause", "contributing"):
            assert s.remediation, f"{s.id} has no remediation"
    ids = [r.id for r in REGISTRY]
    assert len(ids) == len(set(ids))


def test_inputs_unused() -> None:
    assert isinstance(InvestigationInputs(), InvestigationInputs)
    assert StageSummary(signature="x").signature == "x"
    assert baseline_summary is not None

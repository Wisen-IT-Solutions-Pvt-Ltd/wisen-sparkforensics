"""Registry of root-cause hypotheses and the causal links between them.

``explains`` lists hypotheses that are known consequences of this one (an executor container
memory kill explains executor loss, which explains fetch failures after the loss). The root
cause engine uses these links, together with timestamps, to tell initiating causes from
symptoms. A link is only applied when the timing agrees; correlation alone never creates one.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..models.common import Category

C = Category

FAILURES = (
    "task-failures",
    "stage-abort-task-failures",
    "job-failure",
    "sql-failure",
    "task-retry-storm",
    "stage-retry",
    "streaming-query-failure",
    "sql-write-failure",
)
LOSS = (
    "executor-loss",
    "fetch-failure-after-loss",
    "missing-shuffle-output",
    "stage-retry",
    "executor-repeated-loss",
    "task-retry-storm",
)
DRIVER = (
    "job-failure",
    "app-incomplete",
    "py4j-gateway-lost",
    "sql-failure",
    "streaming-query-failure",
    "sparkcontext-shutdown",
)


@dataclass(frozen=True)
class HypothesisInfo:
    key: str
    title: str
    category: Category
    explains: tuple[str, ...] = ()
    symptom: bool = False  # a consequence that should not be reported as a root cause when explained
    verification: str = ""
    prevention: str = ""


def _h(
    key: str,
    title: str,
    cat: Category,
    explains: tuple[str, ...] = (),
    *,
    symptom: bool = False,
    verification: str = "",
    prevention: str = "",
) -> HypothesisInfo:
    return HypothesisInfo(key, title, cat, explains, symptom, verification, prevention)


_MEM_VERIFY = (
    "Rerun the failing stage with the proposed memory change and confirm the same tasks complete without the error."
)
_ALL = (
    # ---- symptoms (consequences of something else)
    _h("task-failures", "Tasks failed", C.UNKNOWN, symptom=True),
    _h(
        "stage-abort-task-failures",
        "Stage aborted after repeated task failures",
        C.UNKNOWN,
        ("job-failure", "sql-failure"),
        symptom=True,
    ),
    _h("stage-retry", "Stages were resubmitted", C.SHUFFLE, symptom=True),
    _h("job-failure", "Jobs failed", C.UNKNOWN, symptom=True),
    _h("sql-failure", "SQL executions failed", C.SQL, symptom=True),
    _h("sql-write-failure", "Write job failed", C.STORAGE, ("job-failure", "sql-failure"), symptom=True),
    _h("task-retry-storm", "Burst of task retries", C.UNKNOWN, symptom=True),
    _h(
        "executor-loss",
        "Executors were lost (cause not recorded)",
        C.EXECUTOR,
        LOSS + FAILURES,
        symptom=True,
        verification="Collect the cluster manager's record of the lost executors (YARN container diagnostics, Kubernetes pod "
        "status) to learn why they stopped.",
    ),
    _h("executor-repeated-loss", "Executors were lost repeatedly", C.EXECUTOR, LOSS, symptom=True),
    _h(
        "fetch-failure-after-loss",
        "Shuffle fetches failed after executors were lost",
        C.SHUFFLE,
        ("stage-retry", *FAILURES),
        symptom=True,
    ),
    _h("missing-shuffle-output", "Shuffle map output was lost", C.SHUFFLE, ("stage-retry", *FAILURES), symptom=True),
    _h("streaming-query-failure", "Streaming query terminated", C.STREAMING, symptom=True),
    _h("py4j-gateway-lost", "Python driver lost its JVM", C.DRIVER, DRIVER, symptom=True),
    _h("app-incomplete", "Application ended without a clean shutdown", C.DRIVER, symptom=True),
    _h("sparkcontext-shutdown", "SparkContext stopped during work", C.DRIVER, DRIVER, symptom=True),
    # ---- memory
    _h(
        "executor-heap-oom",
        "Executor JVM heap exhausted",
        C.MEMORY,
        LOSS + FAILURES,
        verification=_MEM_VERIFY,
        prevention="Track peak heap per stage (spark.eventLog.logStageExecutorMetrics) and alert before it reaches the limit.",
    ),
    _h(
        "executor-gc-overhead",
        "Executor spent nearly all time in GC",
        C.MEMORY,
        LOSS + FAILURES + ("executor-heartbeat-timeout",),
        verification=_MEM_VERIFY,
    ),
    _h(
        "executor-offheap-oom",
        "Executor off-heap memory exhausted",
        C.MEMORY,
        LOSS + FAILURES,
        verification=_MEM_VERIFY,
    ),
    _h(
        "container-memory-limit",
        "Executor containers exceeded their memory limit",
        C.MEMORY,
        LOSS + FAILURES,
        verification="Rerun with more memory overhead and confirm no container is killed; compare process RSS with the limit.",
        prevention="Size memoryOverhead from observed process RSS (ProcessTree* metrics), not from heap size alone.",
    ),
    _h(
        "python-worker-memory",
        "Python workers used too much memory",
        C.MEMORY,
        ("python-worker-crash", *LOSS, *FAILURES),
        verification=_MEM_VERIFY,
    ),
    _h(
        "driver-oom",
        "Driver out of memory",
        C.MEMORY,
        DRIVER,
        verification="Rerun with the collect/toPandas replaced or more driver memory.",
    ),
    _h(
        "execution-memory-shortage",
        "Operators could not acquire execution memory",
        C.MEMORY,
        FAILURES,
        verification=_MEM_VERIFY,
    ),
    _h("spill-pressure", "Heavy spill to disk", C.MEMORY, ("straggler-tasks", "performance-regression")),
    _h(
        "skew-induced-oom",
        "Skewed partitions ran out of memory",
        C.DATA_SKEW,
        LOSS + FAILURES + ("executor-heap-oom", "container-memory-limit"),
    ),
    _h(
        "memory-leak-suspected",
        "Memory use grew steadily (possible leak)",
        C.MEMORY,
        ("executor-heap-oom", "driver-oom"),
        verification="Take heap histograms (jmap -histo) at two points in time on a test run to confirm or rule out a leak.",
    ),
    _h(
        "broadcast-memory-pressure",
        "Large broadcasts consumed memory",
        C.MEMORY,
        ("executor-heap-oom", "driver-oom", "container-memory-limit"),
    ),
    _h("cache-memory-pressure", "Cached data filled storage memory", C.MEMORY, ("spill-pressure", "executor-heap-oom")),
    _h(
        "insufficient-memory-config",
        "Memory configuration too small for the workload",
        C.CONFIGURATION,
        ("executor-heap-oom", "container-memory-limit"),
    ),
    # ---- executor / infrastructure
    _h("executor-heartbeat-timeout", "Executors stopped sending heartbeats", C.EXECUTOR, LOSS + FAILURES),
    _h(
        "executor-killed-sigkill",
        "Executors were killed (SIGKILL) without a recorded reason",
        C.EXECUTOR,
        LOSS + FAILURES,
        verification="Look up the kill in the cluster manager or kernel log (dmesg 'Out of memory: Killed process').",
    ),
    _h(
        "executor-terminated-sigterm",
        "Executors were terminated (SIGTERM) from outside Spark",
        C.EXECUTOR,
        LOSS + FAILURES,
        verification="Check the cluster manager and node logs for who sent the termination (preemption, scale-down, operator).",
    ),
    _h("executor-disk-full", "Executor local disks were full", C.STORAGE, LOSS + FAILURES),
    _h("python-worker-crash", "Python worker processes crashed", C.EXECUTOR, FAILURES),
    _h(
        "executor-preemption",
        "Executors were preempted by the platform",
        C.INFRASTRUCTURE,
        LOSS + FAILURES,
        prevention="Use on-demand capacity for drivers and shuffle-heavy stages, or enable decommissioning with shuffle migration.",
    ),
    _h("node-failure", "Nodes failed or became unreachable", C.INFRASTRUCTURE, LOSS + FAILURES),
    _h("pod-eviction", "Pods were evicted by the node", C.INFRASTRUCTURE, LOSS + FAILURES),
    _h("executor-crash", "Executor JVM crashed", C.EXECUTOR, LOSS + FAILURES),
    _h(
        "resource-allocation-failure",
        "Executors could not be allocated",
        C.INFRASTRUCTURE,
        ("job-stalled", "performance-regression", *DRIVER),
    ),
    _h("job-stalled", "Work stalled waiting for resources", C.PERFORMANCE, symptom=True),
    _h(
        "executor-exclusion",
        "Executors or nodes were excluded after failures",
        C.EXECUTOR,
        ("resource-allocation-failure",),
    ),
    _h("host-level-failure", "Failures concentrated on one host", C.INFRASTRUCTURE, LOSS + FAILURES),
    _h("quota-exhausted", "Resource quota exhausted", C.INFRASTRUCTURE, ("resource-allocation-failure", "job-stalled")),
    _h(
        "cpu-throttling",
        "Containers were CPU-throttled",
        C.INFRASTRUCTURE,
        ("straggler-tasks", "executor-heartbeat-timeout"),
    ),
    _h(
        "image-pull-failure", "Container images could not be pulled", C.INFRASTRUCTURE, ("resource-allocation-failure",)
    ),
    _h("storage-unavailable", "Storage service unavailable", C.STORAGE, FAILURES),
    _h("network-interruption", "Network interruption", C.NETWORK, LOSS + FAILURES + ("shuffle-fetch-failure",)),
    _h("autoscaling-removal", "Autoscaling removed nodes during the run", C.INFRASTRUCTURE, LOSS),
    # ---- driver
    _h("driver-result-size", "Results sent to the driver exceeded the limit", C.DRIVER, DRIVER),
    _h("driver-terminated-abruptly", "Driver process terminated abruptly", C.DRIVER, ("app-incomplete", *DRIVER)),
    _h("listener-bus-overload", "Listener bus dropped events", C.DRIVER),
    _h("sparkcontext-init-failure", "SparkContext failed to initialize", C.DRIVER, DRIVER),
    _h("driver-gc-pressure", "Driver under GC pressure", C.DRIVER, (*DRIVER, "rpc-timeout")),
    _h("broadcast-too-large", "Broadcast relation too large", C.DRIVER, FAILURES),
    _h("plan-complexity", "Query plan too large or deep", C.DRIVER, FAILURES),
    _h("scheduler-delay", "Stages waited long before running", C.PERFORMANCE),
    _h("driver-network", "Driver network failure", C.NETWORK, DRIVER),
    _h(
        "application-cancelled",
        "Work was cancelled on purpose",
        C.APPLICATION_CODE,
        (*FAILURES, "sparkcontext-shutdown"),
    ),
    # ---- task/stage specific
    _h("deterministic-task-failure", "The same partitions fail on every attempt", C.APPLICATION_CODE, FAILURES),
    _h("straggler-tasks", "A few tasks ran much longer than the rest", C.PERFORMANCE, ("performance-regression",)),
    _h("task-commit-denied", "Output commits were denied", C.STORAGE, FAILURES),
    _h("task-result-lost", "Task results were lost", C.EXECUTOR, FAILURES),
    _h("poor-locality", "Tasks ran far from their data", C.PERFORMANCE, ("performance-regression",)),
    _h("task-deserialization-overhead", "Tasks spent long deserializing", C.PERFORMANCE, ("performance-regression",)),
    _h("result-size-anomaly", "Some tasks returned very large results", C.DRIVER, ("driver-result-size", "driver-oom")),
    # ---- GC
    _h(
        "gc-pressure",
        "JVM garbage collection pressure",
        C.MEMORY,
        ("executor-heartbeat-timeout", "straggler-tasks", "executor-loss", "rpc-timeout", "performance-regression"),
    ),
    # ---- shuffle
    _h(
        "shuffle-fetch-failure",
        "Shuffle fetches failed while the source executors were alive",
        C.SHUFFLE,
        ("stage-retry", *FAILURES),
    ),
    _h(
        "shuffle-service-failure",
        "External shuffle service failed",
        C.SHUFFLE,
        ("shuffle-fetch-failure", "stage-retry", *FAILURES),
    ),
    _h("shuffle-corruption", "Shuffle data was corrupt", C.SHUFFLE, ("stage-retry", *FAILURES)),
    _h("shuffle-write-slow", "Shuffle writes were slow", C.SHUFFLE, ("performance-regression", "straggler-tasks")),
    _h("shuffle-imbalance", "Shuffle partitions were very uneven", C.SHUFFLE, ("straggler-tasks", "skew-induced-oom")),
    _h(
        "shuffle-fetch-slow",
        "Tasks waited long for shuffle data",
        C.SHUFFLE,
        ("performance-regression", "straggler-tasks"),
    ),
    _h(
        "shuffle-partitions-too-few",
        "Too few shuffle partitions for the data volume",
        C.CONFIGURATION,
        ("spill-pressure", "executor-heap-oom", "container-memory-limit"),
    ),
    _h(
        "shuffle-partitions-too-many",
        "Too many tiny shuffle partitions",
        C.PERFORMANCE,
        ("performance-regression", "scheduler-delay"),
    ),
    # ---- skew
    _h(
        "data-skew",
        "Data skew",
        C.DATA_SKEW,
        ("straggler-tasks", "skew-induced-oom", "performance-regression", "spill-pressure"),
    ),
    _h(
        "uneven-input-partitioning",
        "Input files or partitions are uneven",
        C.DATA_SKEW,
        ("straggler-tasks", "performance-regression"),
    ),
    _h(
        "slow-executor",
        "A slow executor or host delayed tasks",
        C.INFRASTRUCTURE,
        ("straggler-tasks", "performance-regression"),
    ),
    _h(
        "external-latency",
        "Tasks waited on an external dependency",
        C.PERFORMANCE,
        ("straggler-tasks", "performance-regression"),
    ),
    # ---- data quality
    *(
        _h(
            k,
            t,
            C.DATA_QUALITY,
            FAILURES,
            prevention="Validate inputs against a data contract before the heavy stages run.",
        )
        for k, t in (
            ("schema-mismatch", "Input schema does not match what the job expects"),
            ("malformed-records", "Malformed input records"),
            ("corrupt-input-file", "Corrupt or truncated input file"),
            ("invalid-timestamps", "Invalid timestamp or date values"),
            ("numeric-overflow", "Numeric overflow"),
            ("invalid-encoding", "Invalid character encoding"),
            ("unexpected-nulls", "Unexpected null values"),
            ("contract-violation", "Data contract violated"),
            ("incompatible-schema-evolution", "Incompatible schema change upstream"),
            ("invalid-partition-values", "Invalid partition values"),
            ("duplicate-records", "Duplicate or unexpected-cardinality keys"),
            ("divide-by-zero", "Division by zero in data"),
            ("invalid-cast", "Values cannot be cast to the target type"),
        )
    ),
    # ---- serialization
    *(
        _h(k, t, C.SERIALIZATION, FAILURES)
        for k, t in (
            ("task-not-serializable", "Closure not serializable"),
            ("pickle-failure", "Python object could not be pickled"),
            ("kryo-buffer", "Kryo buffer too small"),
            ("kryo-registration", "Kryo class not registered"),
            ("arrow-conversion", "Arrow conversion failed"),
            ("unpickling-failure", "Python worker data could not be unpickled"),
            ("rpc-message-too-large", "Serialized task exceeds the RPC size limit"),
            ("pandas-udf-schema", "Pandas UDF output does not match its schema"),
        )
    ),
    _h("large-closure", "Large task binaries broadcast", C.SERIALIZATION, ("rpc-message-too-large", "driver-oom")),
    _h("serial-version-mismatch", "Class versions differ between driver and executors", C.DEPENDENCY, FAILURES),
    # ---- dependency
    *(
        _h(
            k,
            t,
            C.DEPENDENCY,
            FAILURES,
            prevention="Pin dependencies in a single environment artifact used by driver and executors.",
        )
        for k, t in (
            ("missing-jvm-class", "JVM class missing from the classpath"),
            ("binary-incompatibility", "Incompatible library versions on the classpath"),
            ("missing-python-module", "Python module missing on executors or driver"),
            ("scala-binary-mismatch", "Jar built for another Scala version"),
            ("jar-conflict", "Several versions of the same jar"),
            ("python-version-mismatch", "Driver and workers use different Python versions"),
            ("pyspark-version-mismatch", "PySpark and Spark versions differ"),
            ("arrow-pandas-version", "Unsupported pandas or PyArrow version"),
            ("java-version-unsupported", "Java version not supported by this Spark version"),
            ("native-library", "Native library could not be loaded"),
            ("driver-executor-env-diff", "Driver and executor environments differ"),
            ("dependency-drift", "Dependencies changed since the last good run"),
        )
    ),
    # ---- streaming
    _h("streaming-lag", "Streaming query falls behind its input", C.STREAMING, ("streaming-stall",)),
    _h("streaming-stall", "Micro-batches stalled", C.STREAMING, symptom=False),
    _h(
        "state-growth",
        "Streaming state grows without bound",
        C.STREAMING,
        ("executor-heap-oom", "streaming-lag", "container-memory-limit"),
    ),
    _h("watermark-stagnation", "Watermark stopped advancing", C.STREAMING, ("state-growth",)),
    _h("checkpoint-incompatible", "Checkpoint incompatible with the query", C.STREAMING, ("streaming-query-failure",)),
    _h("checkpoint-failure", "Checkpoint could not be read or written", C.STREAMING, ("streaming-query-failure",)),
    _h("kafka-unavailable", "Kafka source unavailable", C.STREAMING, ("streaming-query-failure", "streaming-stall")),
    _h("kafka-data-loss", "Kafka data expired before it was read", C.STREAMING, ("streaming-query-failure",)),
    _h("sink-failure", "Streaming sink write failed", C.STREAMING, ("streaming-query-failure",)),
    _h("query-restarts", "Streaming query restarted repeatedly", C.STREAMING),
    _h("trigger-delay", "Micro-batches take longer than the trigger interval", C.STREAMING, ("streaming-lag",)),
    _h("late-data-dropped", "Late rows dropped by the watermark", C.STREAMING),
    _h("sink-bottleneck", "Sink or processing dominates batch time", C.STREAMING, ("streaming-lag", "trigger-delay")),
    _h("source-bottleneck", "Source reads dominate batch time", C.STREAMING, ("streaming-lag", "trigger-delay")),
    # ---- SQL
    *(
        _h(k, t, C.SQL, FAILURES)
        for k, t in (
            ("table-not-found", "Table or view not found"),
            ("sql-unresolved-column", "Column could not be resolved"),
            ("planning-failure", "Query planning failed"),
            ("unsupported-operation", "Unsupported operation"),
            ("broadcast-timeout", "Broadcast timed out"),
            ("cartesian-join", "Cartesian or nested-loop join in a failing query"),
            ("query-complexity", "Very complex query"),
            ("sql-parse-error", "SQL syntax error"),
            ("ambiguous-reference", "Ambiguous column reference"),
            ("datatype-mismatch", "Data type mismatch"),
        )
    ),
    _h("write-path-exists", "Write target already exists", C.STORAGE, ("sql-write-failure", *FAILURES)),
    _h("aqe-plan-change", "Adaptive execution changed the plan at runtime", C.SQL),
    # ---- configuration
    *(
        _h(k, t, C.CONFIGURATION)
        for k, t in (
            ("config-drift", "Configuration changed since the last good run"),
            ("deprecated-config", "Deprecated configuration in use"),
            ("conflicting-config", "Conflicting configuration"),
            ("invalid-timeout-config", "Inconsistent timeout configuration"),
            ("unlimited-result-size", "Unlimited driver result size"),
            ("no-task-retries", "Task retries disabled"),
            ("low-memory-overhead", "Memory overhead set low"),
            ("aqe-disabled", "Adaptive query execution disabled"),
            ("offheap-misconfigured", "Off-heap memory enabled without a size"),
            ("missing-config", "Configuration present in the baseline is missing"),
            ("deploy-mode-changed", "Cluster manager or deploy mode changed"),
            ("resource-drift", "Executor or driver resources changed"),
            ("shuffle-partitions-changed", "Shuffle partition count changed"),
            ("serializer-changed", "Serializer changed"),
            ("ansi-mode-errors", "ANSI SQL mode turns bad values into errors"),
        )
    ),
    # ---- network
    *(
        _h(k, t, C.NETWORK, (*FAILURES, "executor-loss"))
        for k, t in (
            ("rpc-timeout", "RPC timeouts"),
            ("connection-failure", "Connections refused or reset"),
            ("dns-failure", "Host names could not be resolved"),
            ("block-transfer-failure", "Block transfers failed"),
            ("network-wide-timeouts", "Network timeouts across many hosts"),
            ("tls-failure", "TLS handshake failures"),
        )
    ),
    # ---- storage / permission
    *(
        _h(k, t, C.STORAGE, FAILURES)
        for k, t in (
            ("output-commit-failure", "Output commit failed"),
            ("object-store-throttling", "Object store throttled requests"),
            ("input-path-missing", "Input path missing or changed during the run"),
            ("hdfs-block-missing", "HDFS blocks unavailable"),
            ("local-dir-failure", "Local directories unusable"),
            ("delta-concurrent-write", "Concurrent Delta Lake writers conflicted"),
            ("iceberg-commit-conflict", "Iceberg commit conflict"),
        )
    ),
    *(
        _h(k, t, C.PERMISSION, FAILURES)
        for k, t in (
            ("permission-denied", "Permission denied"),
            ("cloud-access-denied", "Cloud storage access denied"),
            ("credential-expiry", "Credentials or tokens expired"),
            ("catalog-privilege", "Missing catalog privileges"),
            ("credentials-missing", "No cloud credentials available"),
        )
    ),
    # ---- performance
    _h("performance-regression", "Run is significantly slower than its baseline", C.PERFORMANCE),
    _h("execution-gaps", "Long gaps with no Spark work", C.PERFORMANCE, ("performance-regression",)),
    _h("critical-path-stage", "One stage dominates the critical path", C.PERFORMANCE),
    _h("low-utilization", "Executors were mostly idle", C.PERFORMANCE),
    _h("duration-anomaly", "Run duration is anomalous for this workload", C.PERFORMANCE),
    _h(
        "stage-regression",
        "A stage became much slower than in the baseline",
        C.PERFORMANCE,
        ("performance-regression",),
    ),
    _h("insufficient-parallelism", "Too few cores for the number of tasks", C.PERFORMANCE, ("performance-regression",)),
    _h("failure-rate-anomaly", "Failure rate is anomalous for this workload", C.UNKNOWN),
    # ---- application code
    _h("user-code-exception", "Application code raised an exception", C.APPLICATION_CODE, FAILURES),
    _h("udf-exception", "A user-defined function failed", C.APPLICATION_CODE, FAILURES),
    _h("assertion-failure", "An assertion failed", C.APPLICATION_CODE, FAILURES),
    _h("driver-code-failure", "Driver-side application code failed", C.APPLICATION_CODE, DRIVER),
    _h("recursion-error", "Stack overflow or recursion limit", C.APPLICATION_CODE, FAILURES + DRIVER),
)

REGISTRY: dict[str, HypothesisInfo] = {h.key: h for h in _ALL}


def info(key: str) -> HypothesisInfo:
    return REGISTRY.get(key) or HypothesisInfo(key, key.replace("-", " ").capitalize(), Category.UNKNOWN)


def explains(a: str, b: str) -> bool:
    return b in info(a).explains

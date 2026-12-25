"""Catalog of known Spark failure kinds and how to recognise them.

Matching prefers structured information over text: a Spark error class (``[DIVIDE_BY_ZERO]``,
``getErrorClass()``) is checked first, then the exception class names in the cause chain, and
message patterns only last. Each match records which of the three it used, so a finding can say
how solid its classification is.

Error classes were checked against the error-conditions catalogs of Spark 3.4, 3.5 and 4.0;
several were renamed between versions (for example ``_LEGACY_ERROR_TEMP_2250`` style
placeholders became named classes), so both spellings are listed where they differ.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..models.common import Category, Severity

C = Category
S = Severity


@dataclass(frozen=True)
class FailureKind:
    id: str
    title: str
    category: Category
    severity: Severity
    error_classes: tuple[
        str, ...
    ] = ()  # exact or prefix ("UNRESOLVED_COLUMN" matches "UNRESOLVED_COLUMN.WITH_SUGGESTION")
    exception_classes: tuple[str, ...] = ()  # simple or fully-qualified names
    message: str | None = None  # regex, case-insensitive
    message_requires_class: tuple[str, ...] = ()  # message pattern counts only inside these classes
    deterministic: bool | None = None  # True: the same input fails again; False: usually transient
    require_both: bool = False  # exception class AND message must match on the same exception
    generic: bool = False  # dropped when a more specific kind matched the same failure
    remediation: str = ""
    _regex: re.Pattern[str] | None = field(default=None, compare=False, repr=False)

    def regex(self) -> re.Pattern[str] | None:
        if self.message is None:
            return None
        if self._regex is None:
            object.__setattr__(self, "_regex", re.compile(self.message, re.IGNORECASE))
        return self._regex


K = FailureKind

CATALOG: tuple[FailureKind, ...] = (
    # ------------------------------------------------------------------ memory
    K(
        "jvm-oom",
        "JVM out of memory",
        C.MEMORY,
        S.CRITICAL,
        exception_classes=("OutOfMemoryError",),
        generic=True,
        remediation="The JVM ran out of a memory pool; the message says which (heap, metaspace, direct, threads).",
    ),
    K(
        "jvm-heap-oom",
        "Java heap space exhausted",
        C.MEMORY,
        S.CRITICAL,
        exception_classes=("OutOfMemoryError",),
        message=r"Java heap space",
        deterministic=True,
        require_both=True,
        remediation="Reduce memory needed per task (more, smaller partitions; avoid collect_list/large windows; "
        "broadcast less) or raise spark.executor.memory / spark.driver.memory.",
    ),
    K(
        "gc-overhead",
        "GC overhead limit exceeded",
        C.MEMORY,
        S.CRITICAL,
        exception_classes=("OutOfMemoryError",),
        message=r"GC overhead limit exceeded",
        deterministic=True,
        require_both=True,
        remediation="The JVM spent almost all time collecting garbage. Reduce live data per task or add heap.",
    ),
    K(
        "direct-memory-oom",
        "Direct (off-heap) buffer memory exhausted",
        C.MEMORY,
        S.HIGH,
        exception_classes=("OutOfMemoryError", "OutOfDirectMemoryError"),
        message=r"Direct buffer memory|OutOfDirectMemoryError|failed to allocate \d+ byte\(s\) of direct memory",
        require_both=True,
        remediation="Raise spark.executor.memoryOverhead (Netty and Arrow use direct memory) or lower "
        "spark.reducer.maxSizeInFlight / Arrow batch sizes.",
    ),
    K(
        "metaspace-oom",
        "Metaspace exhausted",
        C.MEMORY,
        S.HIGH,
        exception_classes=("OutOfMemoryError",),
        message=r"Metaspace|Compressed class space",
        require_both=True,
        remediation="Too many loaded classes (generated code, many UDF jars). Raise -XX:MaxMetaspaceSize or reduce codegen.",
    ),
    K(
        "native-thread-oom",
        "Unable to create native thread",
        C.INFRASTRUCTURE,
        S.HIGH,
        exception_classes=("OutOfMemoryError",),
        message=r"unable to create (?:new )?native thread",
        require_both=True,
        remediation="The process hit an OS thread or memory limit (ulimit -u, container pids limit).",
    ),
    K(
        "unified-memory-acquire",
        "Could not acquire execution memory",
        C.MEMORY,
        S.HIGH,
        exception_classes=("SparkOutOfMemoryError",),
        message=r"Unable to acquire \d+ bytes of memory|UNABLE_TO_ACQUIRE_MEMORY",
        error_classes=("UNABLE_TO_ACQUIRE_MEMORY",),
        remediation="An operator could not get execution memory. Lower data per task or raise executor memory.",
    ),
    K(
        "container-memory-kill",
        "Container killed for exceeding memory limits",
        C.MEMORY,
        S.CRITICAL,
        message=r"Container killed by YARN for exceeding (?:physical )?memory limits|exceeding (?:physical|virtual) memory limits|"
        r"OOMKilled|Container \[pid=\d+,containerID=[^\]]+\] is running beyond physical memory limits|"
        r"The executor with id \S+ exited with exit code 137.*?(?:OOMKilled|memory)",
        remediation="The process (JVM heap + off-heap + Python workers) used more than the container limit. "
        "Raise spark.executor.memoryOverhead (or spark.executor.pyspark.memory for Python), or lower heap use.",
    ),
    K(
        "python-worker-memory",
        "Python worker exceeded its memory limit",
        C.MEMORY,
        S.HIGH,
        exception_classes=("MemoryError",),
        message=r"(?<![\w.])MemoryError\b|Python worker \S+ .*exceed\w* .*memory|spark\.executor\.pyspark\.memory",
        remediation="Python UDFs or pandas conversions allocated too much. Process smaller batches "
        "(spark.sql.execution.arrow.maxRecordsPerBatch) or set spark.executor.pyspark.memory with matching overhead.",
    ),
    # ------------------------------------------------------------------ executor / python worker
    K(
        "executor-lost",
        "Executor lost",
        C.EXECUTOR,
        S.HIGH,
        exception_classes=("ExecutorLostFailure", "ExecutorDeadException"),
        message=r"ExecutorLostFailure|Executor \S+ (?:lost|exited)|Lost executor \S+|Remote RPC client disassociated",
        deterministic=False,
        generic=True,
        remediation="Find why the executor stopped (container kill, node loss, preemption, crash) in cluster-manager evidence.",
    ),
    K(
        "executor-heartbeat-timeout",
        "Executor heartbeat timed out",
        C.EXECUTOR,
        S.HIGH,
        message=r"Executor heartbeat timed out after \d+ ms|heartbeat timed out",
        deterministic=False,
        remediation="The driver stopped hearing from the executor: long GC pauses, an overloaded host or a network "
        "partition. Check GC logs and host metrics before raising spark.network.timeout.",
    ),
    K(
        "python-worker-crash",
        "Python worker crashed",
        C.EXECUTOR,
        S.HIGH,
        error_classes=("PYTHON_WORKER_EXITED_UNEXPECTEDLY", "PYTHON_WORKER_CRASHED"),
        exception_classes=("EOFException",),
        message=r"Python worker exited unexpectedly|Python worker crashed|crashed with exit code|"
        r"Python worker failed to connect back|worker\.py.*(?:SIGSEGV|segmentation fault)",
        remediation="The Python worker process died (native crash, memory kill, os._exit). Check executor stderr for "
        "faulthandler output and the container's memory limit.",
    ),
    K(
        "python-worker-timeout",
        "Python worker failed to connect back",
        C.EXECUTOR,
        S.MEDIUM,
        message=r"Python worker failed to connect back|Timed out while waiting for the Python worker",
        deterministic=False,
        remediation="Python workers start slowly (heavy imports, overloaded host). Check executor load and imports.",
    ),
    K(
        "no-space-left",
        "No space left on device",
        C.STORAGE,
        S.HIGH,
        message=r"No space left on device|Disk quota exceeded|DiskSpaceExhausted",
        remediation="Local disks used for shuffle and spill (spark.local.dir) are full. Add disk, clean old data, "
        "or reduce spill and shuffle volume.",
    ),
    K(
        "local-dir-failure",
        "Cannot create local directory",
        C.STORAGE,
        S.HIGH,
        message=r"Failed to create local dir|Failed to create any local dir|Unable to create .*blockmgr",
        remediation="spark.local.dir (or YARN/Kubernetes local dirs) is missing, read-only or full.",
    ),
    # ------------------------------------------------------------------ shuffle
    K(
        "fetch-failed",
        "Shuffle fetch failed",
        C.SHUFFLE,
        S.HIGH,
        exception_classes=("FetchFailedException",),
        message=r"FetchFailed|FetchFailedException",
        deterministic=False,
        remediation="Shuffle blocks could not be read, usually because the executor that wrote them was lost.",
    ),
    K(
        "missing-shuffle-output",
        "Missing shuffle output location",
        C.SHUFFLE,
        S.HIGH,
        exception_classes=("MetadataFetchFailedException",),
        message=r"Missing an output location for shuffle",
        deterministic=False,
        remediation="Map outputs were lost (executor loss or decommission without migration). Enable the external "
        "shuffle service or shuffle tracking/migration for dynamic allocation.",
    ),
    K(
        "shuffle-corruption",
        "Corrupt shuffle block",
        C.SHUFFLE,
        S.HIGH,
        message=r"Stream is corrupted|Corrupt(?:ed)? shuffle block|FAILED_TO_DECOMPRESS|Failed to decompress|"
        r"corrupted (?:block|stream)|checksum mismatch",
        remediation="Shuffle data failed to decompress or verify: faulty disk/NIC or a codec bug. Look for a common host.",
    ),
    K(
        "shuffle-service-unavailable",
        "External shuffle service unreachable",
        C.SHUFFLE,
        S.HIGH,
        message=r"(?:Failed to connect to|Connection refused).*:7337|ExternalShuffleService|shuffle service.*(?:unavailable|not running)",
        remediation="The external shuffle service on the node is down or unreachable.",
    ),
    # ------------------------------------------------------------------ network
    K(
        "rpc-timeout",
        "RPC timeout",
        C.NETWORK,
        S.MEDIUM,
        exception_classes=("RpcTimeoutException",),
        message=r"Futures timed out after|RpcTimeoutException|spark\.rpc\.askTimeout",
        deterministic=False,
        remediation="A driver/executor RPC did not answer in time: overloaded driver, long GC pauses or network issues.",
    ),
    K(
        "socket-timeout",
        "Network read timed out",
        C.NETWORK,
        S.MEDIUM,
        exception_classes=(
            "SocketTimeoutException",
            "ConnectTimeoutException",
            "ReadTimeoutException",
            "TimeoutException",
        ),
        message=r"Read timed out|connect timed out|Connection timed out|timed out waiting for",
        deterministic=False,
        generic=True,
        remediation="A remote endpoint was slow or unreachable. Check the network path and the remote service.",
    ),
    K(
        "connection-refused",
        "Connection refused or reset",
        C.NETWORK,
        S.MEDIUM,
        exception_classes=("ConnectException", "ClosedChannelException"),
        message=r"Connection refused|Connection reset by peer|Broken pipe|Connection closed|No route to host",
        deterministic=False,
        remediation="The peer process is gone or a firewall dropped the connection.",
    ),
    K(
        "unknown-host",
        "Host name could not be resolved",
        C.NETWORK,
        S.MEDIUM,
        exception_classes=("UnknownHostException", "UnresolvedAddressException"),
        remediation="DNS resolution failed. Check DNS and that the host names in configuration exist.",
    ),
    K(
        "ssl-handshake",
        "TLS handshake failed",
        C.NETWORK,
        S.MEDIUM,
        exception_classes=(
            "SSLHandshakeException",
            "SSLException",
            "CertificateException",
            "CertPathValidatorException",
        ),
        message=r"PKIX path building failed|unable to find valid certification path|certificate (?:expired|verify failed)",
        remediation="Certificates are untrusted or expired. Check truststores and certificate validity.",
    ),
    # ------------------------------------------------------------------ driver
    K(
        "max-result-size",
        "Results exceed spark.driver.maxResultSize",
        C.DRIVER,
        S.HIGH,
        message=r"Total size of serialized results of \d+ tasks .* is bigger than (?:spark\.driver\.maxResultSize|local result size limit)",
        deterministic=True,
        remediation="An action (collect, toPandas, broadcast build) returned too much data to the driver. Write results "
        "to storage instead, or aggregate before collecting.",
    ),
    K(
        "broadcast-timeout",
        "Broadcast timed out",
        C.SQL,
        S.HIGH,
        message=r"Could not execute broadcast in \d+ secs|spark\.sql\.broadcastTimeout",
        remediation="Building the broadcast side took longer than spark.sql.broadcastTimeout: the build side is large "
        "or slow to compute. Disable broadcast for this join or speed up the build side.",
    ),
    K(
        "broadcast-too-large",
        "Broadcast table too large",
        C.DRIVER,
        S.HIGH,
        error_classes=("_LEGACY_ERROR_TEMP_2250", "BROADCAST_TABLE_TOO_LARGE"),
        message=r"Cannot broadcast the table that is larger than|Cannot broadcast the table with \d+ million rows",
        remediation="A broadcast relation exceeded Spark's hard limits; use a shuffle join for this query.",
    ),
    K(
        "codegen-too-large",
        "Generated code too large",
        C.SQL,
        S.MEDIUM,
        message=r"grows beyond 64 KB|Code of method .* grows beyond|JaninoRuntimeException|CompileException",
        remediation="Whole-stage code generation failed for a very wide or deeply nested expression; Spark normally "
        "falls back, but very large plans can still fail. Split the query or reduce generated columns.",
    ),
    K(
        "stack-overflow",
        "Stack overflow",
        C.APPLICATION_CODE,
        S.HIGH,
        exception_classes=("StackOverflowError", "RecursionError"),
        remediation="Very deep plans (long withColumn/union loops, deep lineage) or recursive user code. Checkpoint or "
        "localCheckpoint long lineages, combine withColumn calls into one select, or raise -Xss.",
    ),
    K(
        "py4j-gateway",
        "Py4J gateway lost (driver JVM gone)",
        C.DRIVER,
        S.CRITICAL,
        exception_classes=("Py4JNetworkError", "ConnectionRefusedError"),
        message=r"Answer from Java side is empty|Error while receiving|An error occurred while trying to connect to the Java server|"
        r"Py4JNetworkError|java_gateway.*Connection refused",
        remediation="The Python driver lost its JVM: the driver JVM crashed or was killed (often driver OOM). Check the "
        "driver JVM log and container events.",
    ),
    K(
        "sparkcontext-shutdown",
        "SparkContext was shut down",
        C.DRIVER,
        S.HIGH,
        message=r"SparkContext was shut down|SparkContext has been shutdown|Cannot call methods on a stopped SparkContext|"
        r"cancelled because SparkContext was shut down",
        remediation="The context stopped while work was running; find what stopped it (driver failure, explicit stop, signal).",
    ),
    K(
        "sparkcontext-init",
        "SparkContext initialization failed",
        C.DRIVER,
        S.CRITICAL,
        message=r"Error initializing SparkContext|Could not initialize SparkContext|Failed to initialize Spark session",
        remediation="The session never started: bad master URL, missing resources, invalid configuration or classpath.",
    ),
    K(
        "listener-bus-dropped",
        "Listener bus dropped events",
        C.DRIVER,
        S.MEDIUM,
        message=r"Dropped \d+ events from \w+ since|Dropping event from queue",
        remediation="Listener queues overflowed: event logs and UI are incomplete for this period. Raise "
        "spark.scheduler.listenerbus.eventqueue.capacity or remove slow listeners.",
    ),
    # ------------------------------------------------------------------ serialization
    K(
        "task-not-serializable",
        "Task not serializable",
        C.SERIALIZATION,
        S.HIGH,
        exception_classes=("NotSerializableException",),
        message=r"Task not serializable",
        deterministic=True,
        remediation="A closure captures an object that cannot be serialized. Create it inside the function "
        "(mapPartitions) or make it serializable.",
    ),
    K(
        "pickle-failure",
        "Python object could not be pickled",
        C.SERIALIZATION,
        S.HIGH,
        exception_classes=("PicklingError", "PicklingWarning"),
        message=r"Could not serialize object|Can't pickle|cannot pickle|PicklingError|CONTEXT_ONLY_VALID_ON_DRIVER",
        error_classes=("CONTEXT_ONLY_VALID_ON_DRIVER",),
        deterministic=True,
        remediation="A UDF or closure references something that cannot be pickled (SparkSession, locks, connections, "
        "generators). Create such objects inside the function.",
    ),
    K(
        "unpickling-failure",
        "Data from Python worker could not be unpickled",
        C.SERIALIZATION,
        S.HIGH,
        exception_classes=("UnpicklingError",),
        message=r"invalid load key|unpickling stack underflow|PickleException",
        remediation="The JVM and Python worker disagree on the data stream; often mismatched PySpark/Spark versions or "
        "a worker that printed to stdout.",
    ),
    K(
        "kryo-buffer-overflow",
        "Kryo buffer overflow",
        C.SERIALIZATION,
        S.MEDIUM,
        exception_classes=("KryoException",),
        message=r"Buffer overflow\. Available: \d+, required: \d+",
        require_both=True,
        remediation="Raise spark.kryoserializer.buffer.max (up to 2047m) or avoid huge single records.",
    ),
    K(
        "kryo-unregistered",
        "Kryo class not registered",
        C.SERIALIZATION,
        S.MEDIUM,
        exception_classes=("KryoException", "IllegalArgumentException"),
        message=r"Class is not registered|spark\.kryo\.registrationRequired",
        require_both=True,
        remediation="spark.kryo.registrationRequired=true and a class is missing from spark.kryo.classesToRegister.",
    ),
    K(
        "arrow-conversion",
        "Arrow conversion failed",
        C.SERIALIZATION,
        S.MEDIUM,
        exception_classes=("ArrowInvalid", "ArrowTypeError", "ArrowNotImplementedError"),
        message=r"Could not convert .* with type|ArrowInvalid|Unsupported type in conversion (?:to|from) Arrow|"
        r"arrow\.pyspark\.fallback|Arrow optimization.*failed",
        remediation="A pandas/Arrow conversion hit an unsupported or mixed type. Cast the column explicitly first.",
    ),
    K(
        "pandas-udf-schema",
        "Pandas UDF returned the wrong shape",
        C.SERIALIZATION,
        S.MEDIUM,
        error_classes=(
            "RESULT_COLUMNS_MISMATCH_FOR_PANDAS_UDF",
            "RESULT_LENGTH_MISMATCH_FOR_PANDAS_UDF",
            "RESULT_TYPE_MISMATCH_FOR_ARROW_UDF",
            "SCHEMA_MISMATCH_FOR_PANDAS_UDF",
        ),
        message=r"Number of columns of the returned pandas\.DataFrame doesn't match|Result vector from pandas_udf was not the required length",
        deterministic=True,
        remediation="The function returned columns or rows that do not match the declared return schema.",
    ),
    K(
        "rpc-message-too-large",
        "Serialized task exceeds RPC limit",
        C.SERIALIZATION,
        S.MEDIUM,
        message=r"exceeds max allowed: spark\.rpc\.message\.maxSize|Serialized task .* was \d+ bytes, which exceeds",
        remediation="A task closure is huge (large local variable captured). Broadcast large data instead.",
    ),
    K(
        "invalid-class",
        "Serialized class version mismatch",
        C.DEPENDENCY,
        S.HIGH,
        exception_classes=("InvalidClassException",),
        message=r"local class incompatible: stream classdesc serialVersionUID",
        deterministic=True,
        remediation="Driver and executors serialize the same class from different jar versions. Align jar versions.",
    ),
    # ------------------------------------------------------------------ dependency
    K(
        "class-not-found",
        "Class not found",
        C.DEPENDENCY,
        S.HIGH,
        exception_classes=("ClassNotFoundException", "NoClassDefFoundError"),
        error_classes=("DATA_SOURCE_NOT_FOUND",),
        deterministic=True,
        remediation="A JVM class is missing from the classpath on the driver or executors. Ship the jar with --jars / "
        "spark.jars.packages and check it is on every executor.",
    ),
    K(
        "no-such-method",
        "Binary incompatibility (method or field missing)",
        C.DEPENDENCY,
        S.HIGH,
        exception_classes=(
            "NoSuchMethodError",
            "NoSuchFieldError",
            "AbstractMethodError",
            "IncompatibleClassChangeError",
            "VerifyError",
            "LinkageError",
        ),
        deterministic=True,
        remediation="Two versions of a library are on the classpath, or a jar was built for another Spark/Scala version. "
        "Find the duplicate (spark.driver.userClassPathFirst can hide this, not fix it).",
    ),
    K(
        "python-module-missing",
        "Python module not found",
        C.DEPENDENCY,
        S.HIGH,
        exception_classes=("ModuleNotFoundError", "ImportError"),
        deterministic=True,
        remediation="A Python package is missing on the executors (or the driver). Ship it with --py-files, "
        "spark.archives (conda/venv pack) or install it on the cluster image.",
    ),
    K(
        "python-version-mismatch",
        "Python version differs between driver and workers",
        C.DEPENDENCY,
        S.HIGH,
        error_classes=("PYTHON_VERSION_MISMATCH",),
        message=r"Python in worker has different version|PYTHON_VERSION_MISMATCH",
        deterministic=True,
        remediation="Set PYSPARK_PYTHON and PYSPARK_DRIVER_PYTHON to the same interpreter version.",
    ),
    K(
        "native-library",
        "Native library failed to load",
        C.DEPENDENCY,
        S.MEDIUM,
        exception_classes=("UnsatisfiedLinkError",),
        message=r"native snappy library not available|Unable to load native-hadoop library|libgomp|undefined symbol|"
        r"cannot open shared object file",
        remediation="A native library (.so/.dll) is missing or built for another platform.",
    ),
    K(
        "arrow-version",
        "PyArrow or pandas version unsupported",
        C.DEPENDENCY,
        S.MEDIUM,
        error_classes=("PACKAGE_NOT_INSTALLED", "UNSUPPORTED_PACKAGE_VERSION"),
        message=r"(?:PyArrow|pandas) >= [\d.]+ must be installed|minimum supported version",
        remediation="Install the PyArrow/pandas versions this PySpark release requires on driver and executors.",
    ),
    # ------------------------------------------------------------------ SQL / analysis
    K(
        "unresolved-column",
        "Column cannot be resolved",
        C.SQL,
        S.HIGH,
        error_classes=(
            "UNRESOLVED_COLUMN",
            "MISSING_COLUMN",
            "_LEGACY_ERROR_TEMP_1200",
            "FIELD_NOT_FOUND",
            "UNRESOLVED_FIELD",
            "COLUMN_NOT_FOUND_IN_TABLE",
        ),
        message=r"cannot resolve '?`?[\w.]+`?'? given input columns|Column '.+' does not exist",
        message_requires_class=("AnalysisException",),
        deterministic=True,
        remediation="The query references a column that does not exist in the input: a schema change upstream or a typo.",
    ),
    K(
        "table-not-found",
        "Table or view not found",
        C.SQL,
        S.HIGH,
        error_classes=("TABLE_OR_VIEW_NOT_FOUND", "SCHEMA_NOT_FOUND", "_LEGACY_ERROR_TEMP_1242"),
        exception_classes=("NoSuchTableException", "NoSuchDatabaseException", "NoSuchNamespaceException"),
        message=r"Table or view not found",
        deterministic=True,
        remediation="The table, view or schema does not exist in this catalog (wrong catalog/database, not created yet).",
    ),
    K(
        "parse-error",
        "SQL syntax error",
        C.SQL,
        S.MEDIUM,
        error_classes=("PARSE_SYNTAX_ERROR", "PARSE_EMPTY_STATEMENT", "INVALID_SQL_SYNTAX"),
        exception_classes=("ParseException",),
        deterministic=True,
        remediation="The SQL text does not parse. Check quoting and reserved words (ANSI mode reserves more keywords).",
    ),
    K(
        "ambiguous-reference",
        "Ambiguous column reference",
        C.SQL,
        S.MEDIUM,
        error_classes=("AMBIGUOUS_REFERENCE", "AMBIGUOUS_COLUMN_OR_FIELD", "AMBIGUOUS_REFERENCE_TO_FIELDS"),
        message=r"Reference '.+' is ambiguous",
        deterministic=True,
        remediation="Two inputs expose the same column name (often after a self-join). Alias the DataFrames.",
    ),
    K(
        "datatype-mismatch",
        "Data type mismatch in expression",
        C.SQL,
        S.MEDIUM,
        error_classes=(
            "DATATYPE_MISMATCH",
            "UNSUPPORTED_DATATYPE",
            "INCOMPATIBLE_DATA_FOR_TABLE",
            "INCOMPATIBLE_COLUMN_TYPE",
        ),
        message=r"due to data type mismatch",
        deterministic=True,
        remediation="An expression combines incompatible types. Cast explicitly.",
    ),
    K(
        "unsupported-operation",
        "Unsupported operation",
        C.SQL,
        S.MEDIUM,
        error_classes=(
            "UNSUPPORTED_FEATURE",
            "UNSUPPORTED_GENERATOR",
            "UNSUPPORTED_SUBQUERY_EXPRESSION_CATEGORY",
            "NON_TIME_WINDOW_NOT_SUPPORTED_IN_STREAMING",
            "STREAMING_OUTPUT_MODE",
        ),
        exception_classes=("UnsupportedOperationException", "UnsupportedOperationChecker"),
        deterministic=True,
        remediation="The operation is not supported in this context (streaming, data source or Spark version).",
    ),
    K(
        "planning-failure",
        "Query planning failed",
        C.SQL,
        S.HIGH,
        message=r"Max iterations \(\d+\) reached for batch|INTERNAL_ERROR|couldn't find .* in |Couldn't find .* in \[",
        error_classes=("INTERNAL_ERROR",),
        remediation="The optimizer or planner failed internally. Simplify the query; report it with the plan if it reproduces.",
    ),
    K(
        "path-already-exists",
        "Output path already exists",
        C.STORAGE,
        S.MEDIUM,
        error_classes=("PATH_ALREADY_EXISTS", "LOCATION_ALREADY_EXISTS"),
        exception_classes=("FileAlreadyExistsException",),
        message=r"path .* already exists",
        deterministic=True,
        remediation="The writer's save mode is errorifexists and the target exists. Use the intended mode explicitly.",
    ),
    K(
        "task-write-failed",
        "Task failed while writing rows",
        C.STORAGE,
        S.HIGH,
        error_classes=("TASK_WRITE_FAILED",),
        message=r"Task failed while writing rows|Job aborted\.\s*$|TASK_WRITE_FAILED",
        generic=True,
        remediation="A write task failed; the real cause is the nested exception.",
    ),
    # ------------------------------------------------------------------ data quality
    K(
        "divide-by-zero",
        "Division by zero (ANSI mode)",
        C.DATA_QUALITY,
        S.MEDIUM,
        error_classes=("DIVIDE_BY_ZERO", "INTERVAL_DIVIDED_BY_ZERO"),
        exception_classes=("ArithmeticException",),
        message=r"Division by zero|/ by zero",
        deterministic=True,
        remediation="Input contains zero divisors; ANSI mode (default on in Spark 4.0) raises instead of returning null. "
        "Use try_divide or guard the divisor.",
    ),
    K(
        "arithmetic-overflow",
        "Arithmetic or cast overflow",
        C.DATA_QUALITY,
        S.MEDIUM,
        error_classes=(
            "ARITHMETIC_OVERFLOW",
            "CAST_OVERFLOW",
            "NUMERIC_VALUE_OUT_OF_RANGE",
            "NUMERIC_OUT_OF_SUPPORTED_RANGE",
            "CAST_OVERFLOW_IN_TABLE_INSERT",
            "DECIMAL_PRECISION_EXCEEDS_MAX_PRECISION",
        ),
        message=r"\boverflow\b|out of range of|cannot be represented as Decimal",
        deterministic=True,
        remediation="Values exceed the target type. Widen the type or use try_* functions.",
    ),
    K(
        "cast-invalid-input",
        "Invalid value for cast",
        C.DATA_QUALITY,
        S.MEDIUM,
        error_classes=("CAST_INVALID_INPUT", "CONVERSION_INVALID_INPUT", "INVALID_FORMAT"),
        exception_classes=("NumberFormatException",),
        message=r"The value .* of the type .* cannot be cast to|invalid input syntax for type",
        deterministic=True,
        remediation="Input values cannot be cast to the target type. Clean the column or use try_cast.",
    ),
    K(
        "datetime-parse",
        "Timestamp or date could not be parsed",
        C.DATA_QUALITY,
        S.MEDIUM,
        error_classes=(
            "CANNOT_PARSE_TIMESTAMP",
            "INCONSISTENT_BEHAVIOR_CROSS_VERSION",
            "DATETIME_OVERFLOW",
            "INVALID_DATETIME_PATTERN",
        ),
        exception_classes=("DateTimeParseException", "DateTimeException"),
        message=r"Text '.*' could not be parsed|Fail to parse '.*' in the new parser",
        deterministic=True,
        remediation="Timestamps do not match the pattern, or the Spark 3 parser behaves differently from the legacy one.",
    ),
    K(
        "malformed-record",
        "Malformed records (FAILFAST)",
        C.DATA_QUALITY,
        S.HIGH,
        error_classes=(
            "MALFORMED_RECORD_IN_PARSING",
            "MALFORMED_CSV_RECORD",
            "CANNOT_PARSE_JSON_FIELD",
            "_LEGACY_ERROR_TEMP_2177",
        ),
        exception_classes=("BadRecordException", "JsonParseException", "MalformedCSVException"),
        message=r"Malformed records are detected in record parsing|Malformed CSV record",
        deterministic=True,
        remediation="Input records do not match the schema and mode=FAILFAST. Inspect the files named in the error; "
        "use PERMISSIVE with a corrupt-record column to quarantine bad rows.",
    ),
    K(
        "corrupt-file",
        "Corrupted or unreadable input file",
        C.DATA_QUALITY,
        S.HIGH,
        error_classes=("CANNOT_READ_FILE_FOOTER", "_LEGACY_ERROR_TEMP_2254"),
        message=r"is not a Parquet file|Could not read footer|Can not read value at \d+ in block|Unexpected end of "
        r"(?:input|file|stream)|Malformed ORC file|not a valid (?:ORC|Avro|Delta)|EOFException.*(?:parquet|orc)|"
        r"CRC check failed",
        deterministic=True,
        remediation="An input file is truncated or corrupt (often a partial write). Identify it from the error "
        "and restore it; spark.sql.files.ignoreCorruptFiles skips such files but hides data loss.",
    ),
    K(
        "schema-mismatch",
        "File schema does not match the read schema",
        C.DATA_QUALITY,
        S.HIGH,
        error_classes=(
            "CANNOT_MERGE_SCHEMAS",
            "CANNOT_MERGE_INCOMPATIBLE_DATA_TYPE",
            "PARQUET_COLUMN_DATA_TYPE_MISMATCH",
            "_LEGACY_ERROR_TEMP_2063",
            "FAILED_READ_FILE.PARQUET_COLUMN_DATA_TYPE_MISMATCH",
            "DELTA_FAILED_TO_MERGE_FIELDS",
            "DELTA_SCHEMA_CHANGED",
        ),
        exception_classes=("SchemaColumnConvertNotSupportedException",),
        message=r"Parquet column cannot be converted|Expected: \w+, Found: \w+|Failed to merge incompatible data types|"
        r"schema mismatch|Unable to infer schema",
        deterministic=True,
        remediation="Files under the same table were written with different types for a column. Find the files "
        "(the error names one), rewrite them, or read with an explicit, compatible schema.",
    ),
    K(
        "invalid-encoding",
        "Invalid character encoding",
        C.DATA_QUALITY,
        S.MEDIUM,
        exception_classes=(
            "MalformedInputException",
            "UnmappableCharacterException",
            "UnicodeDecodeError",
            "UnicodeEncodeError",
            "CharacterCodingException",
        ),
        message=r"Invalid UTF-8|Input length = 1",
        deterministic=True,
        remediation="Input bytes are not valid in the declared encoding. Set the reader's encoding option.",
    ),
    K(
        "null-value",
        "Unexpected null value",
        C.DATA_QUALITY,
        S.MEDIUM,
        error_classes=(
            "NOT_NULL_CONSTRAINT_VIOLATION",
            "NULLABLE_COLUMN_OR_FIELD",
            "NOT_NULL_ASSERT_VIOLATION",
            "DELTA_NOT_NULL_CONSTRAINT_VIOLATED",
        ),
        exception_classes=("NullPointerException",),
        message=r"NoneType' object has no attribute|unsupported operand type\(s\) for .*NoneType|"
        r"'NoneType' object is not (?:subscriptable|iterable)",
        deterministic=True,
        remediation="Code or a constraint received null/None where a value was expected. Handle nulls explicitly.",
    ),
    K(
        "invalid-partition-value",
        "Invalid partition value",
        C.DATA_QUALITY,
        S.MEDIUM,
        error_classes=("CAST_INVALID_INPUT_IN_PARTITION", "PARTITIONS_NOT_FOUND", "INVALID_PARTITION_VALUE"),
        message=r"Failed to cast value .* to .* for partition column|Partition column .* not found|Conflicting partition column names",
        deterministic=True,
        remediation="Partition directory values do not fit the partition column type, or partition layouts conflict.",
    ),
    # ------------------------------------------------------------------ permission / storage
    K(
        "permission-denied",
        "Permission denied",
        C.PERMISSION,
        S.HIGH,
        exception_classes=("AccessControlException", "AccessDeniedException", "PermissionError", "SecurityException"),
        message=r"Permission denied|Access is denied|not authorized to perform|is not allowed to",
        deterministic=True,
        remediation="The identity running the job lacks permission on the path or resource named in the error.",
    ),
    K(
        "cloud-forbidden",
        "Cloud storage request forbidden",
        C.PERMISSION,
        S.HIGH,
        message=r"Status Code: 403|403 Forbidden|AuthorizationPermissionMismatch|AuthorizationFailure|AccessDenied\b|"
        r"does not have storage\.objects\.\w+ access|StatusCode=403",
        deterministic=True,
        remediation="The cloud identity (IAM role, service principal, service account) lacks access to the bucket/container.",
    ),
    K(
        "credentials-missing",
        "Cloud credentials not found",
        C.PERMISSION,
        S.HIGH,
        message=r"Unable to load (?:AWS )?credentials|No AWS Credentials provided|NoCredentialsError|"
        r"DefaultAzureCredential failed|Could not load the default credentials|"
        r"credential provider.*(?:failed|not found)",
        remediation="No credentials were available on the driver or executors. Check instance roles / workload identity.",
    ),
    K(
        "token-expired",
        "Security token or ticket expired",
        C.PERMISSION,
        S.HIGH,
        message=r"token (?:is )?expired|ExpiredToken|The provided token has expired|GSSException|"
        r"Delegation Token can be issued only|Kerberos.*(?:expired|failed)|Clock skew too great",
        deterministic=False,
        remediation="A delegation token, Kerberos ticket or STS token expired during a long job. Configure renewal "
        "(spark.kerberos.keytab/principal) or shorter jobs.",
    ),
    K(
        "catalog-privilege",
        "Insufficient catalog privileges",
        C.PERMISSION,
        S.HIGH,
        error_classes=("INSUFFICIENT_PERMISSIONS", "INSUFFICIENT_TABLE_PROPERTY", "PERMISSION_DENIED"),
        message=r"User does not have (?:privilege|permission)|does not have \w+ privilege",
        deterministic=True,
        remediation="The catalog (Unity Catalog, Ranger, Lake Formation) denied the table operation.",
    ),
    K(
        "file-not-found",
        "File or path not found",
        C.STORAGE,
        S.HIGH,
        error_classes=("PATH_NOT_FOUND", "FILE_NOT_EXIST", "_LEGACY_ERROR_TEMP_2055"),
        exception_classes=("FileNotFoundException", "NoSuchFileException", "FileNotFoundError"),
        message=r"Path does not exist|No such file or directory|It is possible the underlying files have been updated",
        deterministic=True,
        remediation="The input path is missing, or files were replaced while the job ran (REFRESH TABLE, or avoid "
        "overwriting a table that is being read).",
    ),
    K(
        "object-store-throttling",
        "Object store throttling",
        C.STORAGE,
        S.MEDIUM,
        message=r"SlowDown|503 Service Unavailable|Please reduce your request rate|RequestRateTooLarge|"
        r"TooManyRequests|Status Code: 429|ServerBusy|rateLimitExceeded",
        deterministic=False,
        remediation="The object store throttled requests. Reduce request rate (fewer, larger files; S3A retries/backoff).",
    ),
    K(
        "hdfs-block-missing",
        "HDFS block missing or unreadable",
        C.STORAGE,
        S.HIGH,
        exception_classes=("BlockMissingException", "ChecksumException"),
        message=r"Could not obtain block|No live nodes contain|BlockMissingException",
        remediation="HDFS cannot serve a block: DataNodes down or under-replicated files.",
    ),
    K(
        "output-commit",
        "Output commit failed",
        C.STORAGE,
        S.HIGH,
        message=r"Failed to rename|Commit denied|Failed to commit task|OutputCommitCoordinator|"
        r"rename .* returned false|SparkHadoopWriter.*Aborting job",
        remediation="The output committer could not move task output into place. Check object-store committers and "
        "concurrent writers to the same path.",
    ),
    K(
        "delta-concurrent",
        "Delta Lake concurrent modification",
        C.STORAGE,
        S.MEDIUM,
        exception_classes=(
            "ConcurrentAppendException",
            "ConcurrentDeleteReadException",
            "ConcurrentDeleteDeleteException",
            "ConcurrentTransactionException",
            "MetadataChangedException",
            "ProtocolChangedException",
            "ConcurrentWriteException",
        ),
        error_classes=(
            "DELTA_CONCURRENT_APPEND",
            "DELTA_CONCURRENT_DELETE_READ",
            "DELTA_CONCURRENT_TRANSACTION",
            "DELTA_METADATA_CHANGED",
        ),
        deterministic=False,
        remediation="Another writer committed to the same Delta table first. Partition writers apart or retry the transaction.",
    ),
    K(
        "iceberg-commit",
        "Iceberg commit conflict",
        C.STORAGE,
        S.MEDIUM,
        exception_classes=("CommitFailedException", "CommitStateUnknownException", "ValidationException"),
        message=r"Cannot commit .* because base metadata location|Commit failed",
        message_requires_class=("CommitFailedException", "ValidationException"),
        deterministic=False,
        remediation="Concurrent commits to the same Iceberg table conflicted; retries are configured per table (commit.retry.*).",
    ),
    # ------------------------------------------------------------------ streaming
    K(
        "state-schema-incompatible",
        "Streaming state is incompatible with the query",
        C.STREAMING,
        S.HIGH,
        error_classes=(
            "STATE_STORE_KEY_SCHEMA_NOT_COMPATIBLE",
            "STATE_STORE_VALUE_SCHEMA_NOT_COMPATIBLE",
            "STREAMING_STATEFUL_OPERATOR_NOT_MATCH_IN_STATE_METADATA",
            "STATE_STORE_INCOMPATIBLE",
            "STATEFUL_PROCESSOR_INCORRECT_TIME_MODE_TO_ASSIGN_TTL",
            "STATE_STORE_UNSUPPORTED_OPERATION",
            "INCOMPATIBLE_STATE_SCHEMA",
        ),
        message=r"Provided schema doesn't match to the schema for existing state|not compatible with existing state",
        deterministic=True,
        remediation="The query's stateful operators changed but the checkpoint holds state from the old query. Revert "
        "the change, or start from a new checkpoint (losing state) after planning the migration. Never edit checkpoints.",
    ),
    K(
        "checkpoint-incompatible",
        "Checkpoint incompatible or corrupt",
        C.STREAMING,
        S.HIGH,
        error_classes=(
            "CHECKPOINT_FILE_CHECKSUM_VERIFICATION_FAILED",
            "CANNOT_LOAD_STATE_STORE",
            "STREAMING_CHECKPOINT_METADATA_ERROR",
            "INVALID_CHECKPOINT",
        ),
        message=r"checkpoint location .* (?:is incompatible|is from|was not created)|Log file was malformed|"
        r"HDFSMetadataLog|Failed to read log file|Error reading (?:delta|snapshot) file|CANNOT_LOAD_STATE_STORE|"
        r"There are \[\d+\] sources in the checkpoint offsets",
        remediation="The checkpoint cannot be read or does not match the query (sources changed, partial writes, "
        "Spark version change). Restore from backup or start a new checkpoint deliberately.",
    ),
    K(
        "kafka-offset-out-of-range",
        "Kafka offsets out of range (possible data loss)",
        C.STREAMING,
        S.HIGH,
        exception_classes=("OffsetOutOfRangeException",),
        message=r"Some data may have been lost|failOnDataLoss|offsets out of range|are not available any more",
        remediation="Kafka retention deleted data the query had not yet read. Decide whether data loss is acceptable "
        "(failOnDataLoss) and raise retention or consumer throughput.",
    ),
    K(
        "kafka-unavailable",
        "Kafka broker or topic unavailable",
        C.STREAMING,
        S.HIGH,
        exception_classes=(
            "TimeoutException",
            "KafkaException",
            "BrokerNotAvailableException",
            "UnknownTopicOrPartitionException",
            "TopicAuthorizationException",
        ),
        message=r"Failed to construct kafka consumer|Timeout of \d+ms expired before the position|"
        r"Timed out waiting for a node assignment|UnknownTopicOrPartition|Topic .* not present in metadata",
        message_requires_class=("TimeoutException", "KafkaException", "StreamingQueryException"),
        deterministic=False,
        remediation="Kafka brokers, the topic or ACLs were unavailable to the query.",
    ),
    K(
        "foreach-batch-failure",
        "Sink write (foreachBatch / writeStream) failed",
        C.STREAMING,
        S.HIGH,
        error_classes=("FOREACH_BATCH_USER_FUNCTION_ERROR", "STREAM_FAILED"),
        message=r"foreachBatch|ForeachBatchSink|Error in foreachBatch",
        remediation="The sink or user batch function failed; see the nested exception.",
    ),
    K(
        "streaming-query-exception",
        "Streaming query terminated with an exception",
        C.STREAMING,
        S.HIGH,
        exception_classes=("StreamingQueryException",),
        generic=True,
        remediation="The query stopped; the nested exception is the cause.",
    ),
    # ------------------------------------------------------------------ application code / cancellation
    K(
        "user-cancelled",
        "Job cancelled by the application or a user",
        C.APPLICATION_CODE,
        S.LOW,
        message=r"cancelled as part of cancellation of all jobs|cancelled because .*cancelJobGroup|Job \d+ cancelled|"
        r"part of cancelled job group|killed via the Web UI|Stage cancelled|Killed by user|cancelled by user",
        exception_classes=("TaskKilledException",),
        remediation="The job was cancelled on purpose (cancelJobGroup, UI kill, timeout in the application).",
    ),
    K(
        "assertion",
        "Assertion failed",
        C.APPLICATION_CODE,
        S.MEDIUM,
        exception_classes=("AssertionError",),
        deterministic=True,
        remediation="An assertion in application or library code failed; the message names the condition.",
    ),
    K(
        "user-python-error",
        "Exception raised in Python code",
        C.APPLICATION_CODE,
        S.MEDIUM,
        exception_classes=(
            "ValueError",
            "TypeError",
            "KeyError",
            "IndexError",
            "AttributeError",
            "NameError",
            "ZeroDivisionError",
            "RuntimeError",
            "LookupError",
            "JSONDecodeError",
        ),
        deterministic=True,
        generic=True,
        remediation="Python code (often a UDF) raised an exception for some input. The user frame shows where.",
    ),
    K(
        "illegal-argument",
        "Illegal argument or state",
        C.APPLICATION_CODE,
        S.MEDIUM,
        exception_classes=("IllegalArgumentException", "IllegalStateException", "NumberFormatException"),
        generic=True,
        remediation="Code or configuration passed an invalid value; read the message for which one.",
    ),
    K(
        "system-exit",
        "Process exited explicitly",
        C.APPLICATION_CODE,
        S.MEDIUM,
        exception_classes=("SystemExit",),
        message=r"System\.exit|sys\.exit|exited with code [1-9]",
        remediation="Application code exited the process.",
    ),
)

CATALOG_VERSION = "2026.12"
BY_ID = {k.id: k for k in CATALOG}


def _class_matches(names: tuple[str, ...], class_name: str) -> bool:
    simple = class_name.rsplit(".", 1)[-1].rsplit("$", 1)[-1]
    return any(n in (class_name, simple) for n in names)


def _error_class_matches(prefixes: tuple[str, ...], error_class: str) -> bool:
    return any(error_class == p or error_class.startswith(p + ".") for p in prefixes)

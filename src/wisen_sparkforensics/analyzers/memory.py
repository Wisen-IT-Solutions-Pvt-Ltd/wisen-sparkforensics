"""Memory forensics: configured limits, observed peaks, spill and memory-failure classification.

Peak values come from Spark's executor metrics (``Task Executor Metrics`` in task-end events,
``SparkListenerStageExecutorMetrics`` when ``spark.eventLog.logStageExecutorMetrics`` is on, or
the REST API's ``peakMemoryMetrics``). They are sampled at heartbeats, so short spikes can be
missed. No heap dump is ever requested; object-level leak claims need heap profiles this package
does not collect.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..models.execution import ExecutionModel
from ..utils.units import parse_size

MIB = 1024**2
DEFAULT_EXECUTOR_MEMORY = 1024 * MIB
MIN_OVERHEAD = 384 * MIB


@dataclass
class MemoryConfig:
    executor_heap: float | None
    executor_overhead: float | None
    overhead_explicit: bool
    pyspark_memory: float | None
    offheap_enabled: bool
    offheap_size: float | None
    driver_heap: float | None
    driver_overhead: float | None
    max_result_size: float | None  # None = not set (default 1g); 0 = unlimited
    memory_fraction: float
    storage_fraction: float
    executor_cores: int | None

    @property
    def container_estimate(self) -> float | None:
        """Heap + overhead + pyspark memory + off-heap, as YARN/Kubernetes size the container."""
        if self.executor_heap is None:
            return None
        total = self.executor_heap + (self.executor_overhead or 0) + (self.pyspark_memory or 0)
        if self.offheap_enabled and self.offheap_size:
            total += self.offheap_size
        return total

    @property
    def heap_per_core(self) -> float | None:
        if self.executor_heap is None or not self.executor_cores:
            return None
        return self.executor_heap / self.executor_cores

    @property
    def unified_memory(self) -> float | None:
        if self.executor_heap is None:
            return None
        return max(0.0, self.executor_heap - 300 * MIB) * self.memory_fraction


def memory_config(model: ExecutionModel) -> MemoryConfig:
    c = model.conf
    heap = parse_size(c("spark.executor.memory"), "m")
    if heap is None and not model.is_local_mode:
        heap = DEFAULT_EXECUTOR_MEMORY
    overhead = parse_size(
        c("spark.executor.memoryOverhead")
        or c("spark.yarn.executor.memoryOverhead")
        or c("spark.kubernetes.memoryOverhead"),
        "m",
    )
    explicit = overhead is not None
    if overhead is None and heap is not None:
        factor = float(c("spark.executor.memoryOverheadFactor") or c("spark.kubernetes.memoryOverheadFactor") or 0.10)
        overhead = max(MIN_OVERHEAD, heap * factor)
    try:
        cores = int(c("spark.executor.cores") or 0) or None
    except ValueError:
        cores = None
    mrs = c("spark.driver.maxResultSize")
    return MemoryConfig(
        executor_heap=heap,
        executor_overhead=overhead,
        overhead_explicit=explicit,
        pyspark_memory=parse_size(c("spark.executor.pyspark.memory"), "m"),
        offheap_enabled=(c("spark.memory.offHeap.enabled", "false") or "").lower() == "true",
        offheap_size=parse_size(c("spark.memory.offHeap.size"), ""),
        driver_heap=parse_size(c("spark.driver.memory"), "m") or DEFAULT_EXECUTOR_MEMORY,
        driver_overhead=parse_size(c("spark.driver.memoryOverhead"), "m"),
        max_result_size=parse_size(mrs, "") if mrs is not None else None,
        memory_fraction=_float(c("spark.memory.fraction"), 0.6),
        storage_fraction=_float(c("spark.memory.storageFraction"), 0.5),
        executor_cores=cores,
    )


def _float(v: str | None, default: float) -> float:
    try:
        return float(v) if v is not None else default
    except ValueError:
        return default


@dataclass
class ExecutorMemoryView:
    executor_id: str
    heap_peak: float | None
    heap_limit: float | None
    offheap_peak: float | None
    direct_peak: float | None
    python_rss_peak: float | None
    jvm_rss_peak: float | None
    other_rss_peak: float | None
    execution_peak: float | None
    storage_peak: float | None

    @property
    def heap_ratio(self) -> float | None:
        if self.heap_peak is None or not self.heap_limit:
            return None
        return self.heap_peak / self.heap_limit

    @property
    def process_rss(self) -> float | None:
        vals = [v for v in (self.jvm_rss_peak, self.python_rss_peak, self.other_rss_peak) if v is not None]
        return sum(vals) if vals else None


@dataclass
class StageMemoryView:
    stage: str
    time_ms: int | None
    spill_memory: float
    spill_disk: float
    peak_execution_max: float | None
    heap_peak: float | None
    input_or_shuffle: float

    @property
    def spill_ratio(self) -> float | None:
        return self.spill_disk / self.input_or_shuffle if self.input_or_shuffle > 0 else None


@dataclass
class MemoryAnalysis:
    config: MemoryConfig
    executors: list[ExecutorMemoryView] = field(default_factory=list)
    stages: list[StageMemoryView] = field(default_factory=list)
    has_peaks: bool = False
    total_disk_spill: float = 0.0
    total_memory_spill: float = 0.0
    broadcast_bytes_max: float | None = None
    cached_bytes: float = 0.0

    def executor(self, executor_id: str) -> ExecutorMemoryView | None:
        return next((e for e in self.executors if e.executor_id == executor_id), None)

    def heap_timeline(self) -> list[tuple[int, float]]:
        return [(s.time_ms, s.heap_peak) for s in self.stages if s.time_ms is not None and s.heap_peak]

    def to_dict(self) -> dict[str, Any]:
        return {
            "config": self.config.__dict__,
            "container_estimate": self.config.container_estimate,
            "has_peaks": self.has_peaks,
            "total_disk_spill": self.total_disk_spill,
            "total_memory_spill": self.total_memory_spill,
            "executors": [e.__dict__ | {"heap_ratio": e.heap_ratio} for e in self.executors],
            "broadcast_bytes_max": self.broadcast_bytes_max,
        }


def analyze_memory(model: ExecutionModel) -> MemoryAnalysis:
    cfg = memory_config(model)
    out = MemoryAnalysis(config=cfg)
    for ex in model.executors:
        p = ex.peak_metrics
        if not p:
            continue
        heap_limit = cfg.driver_heap if ex.is_driver else cfg.executor_heap
        view = ExecutorMemoryView(
            executor_id=ex.executor_id,
            heap_peak=p.get("JVMHeapMemory") or None,
            heap_limit=heap_limit,
            offheap_peak=p.get("JVMOffHeapMemory") or None,
            direct_peak=p.get("DirectPoolMemory") or None,
            python_rss_peak=p.get("ProcessTreePythonRSSMemory") or None,
            jvm_rss_peak=p.get("ProcessTreeJVMRSSMemory") or None,
            other_rss_peak=p.get("ProcessTreeOtherRSSMemory") or None,
            execution_peak=(p.get("OnHeapExecutionMemory") or 0) + (p.get("OffHeapExecutionMemory") or 0) or None,
            storage_peak=(p.get("OnHeapStorageMemory") or 0) + (p.get("OffHeapStorageMemory") or 0) or None,
        )
        if view.heap_peak:
            out.has_peaks = True
        out.executors.append(view)
    for st in model.stages:
        out.total_disk_spill += st.disk_spilled_bytes
        out.total_memory_spill += st.memory_spilled_bytes
        out.stages.append(
            StageMemoryView(
                stage=st.key,
                time_ms=st.completion_ms,
                spill_memory=st.memory_spilled_bytes,
                spill_disk=st.disk_spilled_bytes,
                peak_execution_max=st.peak_execution_memory.maximum,
                heap_peak=st.executor_peaks.get("JVMHeapMemory") or None,
                input_or_shuffle=st.input_bytes + st.shuffle_read_bytes,
            )
        )
    sizes = [
        op.metrics.get("data size")
        for q in model.sql
        for op in (q.final_operators or q.operators)
        if op.name.startswith("BroadcastExchange") and op.metrics.get("data size")
    ]
    out.broadcast_bytes_max = max((s for s in sizes if s is not None), default=None)
    return out

"""Parse a JVM GC log (unified logging, G1/Parallel/ZGC/Shenandoah) and summarize pauses."""

from _common import SYN
from wisen_sparkforensics.analyzers import analyze_gc_log
from wisen_sparkforensics.sources import GCLogParser

gc = GCLogParser().parse_file(SYN / "heartbeat-gc" / "executor-3-gc.log")
print("collector:", gc.collector, "| format:", gc.format, "| pauses:", gc.pauses, "| full GCs:", gc.full_gcs)
summary = analyze_gc_log(gc)
for key, value in summary.to_dict().items():
    print(f"{key:>28}: {value}")

# Limitations

## What the method can and cannot do

- **Hypotheses, not proofs.** A *confirmed* status means the cause itself was observed by an
  authoritative source, for example a platform OOM kill with its exit code. It still says nothing
  about *why* memory grew. Verify fixes by rerunning and comparing.
- **Confidence is a ranking aid.** The numbers follow documented formulas (see
  [Concepts](concepts.md)). They are not calibrated probabilities.
- **The evidence bounds the answer.** Without executor logs or platform exports, an executor
  killed by the OS appears as "lost", and the report says the cause was not recorded. Heap
  contents, per-row errors and network packet loss are not in Spark's records.
- **Clock alignment is estimated.** Offsets come from anchor lines. With few anchors, ordering
  across hosts within the tolerance (`clock_skew_tolerance_ms`) is uncertain, and causal links
  are not applied inside that window.
- **Quantiles are sampled.** Above the reservoir size, stage quantiles are estimates; counts and
  sums stay exact.
- **Redaction is pattern based.** It can miss unusual secret formats.

## Not tested yet

- Event logs from Spark 3.4 and 3.5 (the parser follows the shared JsonProtocol).
- Managed platforms: Databricks, EMR, Dataproc, Synapse, Fabric.
- The live Kubernetes fetcher (`[kubernetes]`). There are no live fetchers for cloud logging
  services yet: export those logs to files.
- PDF export (WeasyPrint).
- Spark Connect sessions.

## Accuracy

The accuracy numbers ([Diagnostic accuracy](accuracy.md)) come from 22 labelled fixtures, 8 of
them synthetic. They show the rules work on the failures the fixtures contain, not how often the
tool is right on production incidents. If you run it on your incidents, sanitized fixtures and
labels are very welcome contributions.

See also [IMPLEMENTATION_STATUS.md](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics/blob/main/IMPLEMENTATION_STATUS.md).

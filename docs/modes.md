# Operating modes

`sparkforensics modes` prints this table from the code (`wisen_sparkforensics.MODES`).

| | offline | live-read-only | instrumented | deep |
|---|---|---|---|---|
| **Reads** | Event logs, text logs, GC logs, platform exports, streaming progress files, bundles, stack traces | Application id, version and configuration; Spark REST API (UI or History Server); status tracker; streaming query status | DataFrame transformation tracing (explicit wrappers), streaming progress listener, executor environment fingerprints | Bounded data samples: key profiling, data contract validation |
| **Permissions** | Read access to the files | The SparkSession, or the UI / History Server URL | `authorized=True` in code and permission to change the application | `authorized=True` and read access to the data |
| **Overhead** | Local CPU and memory | A few REST GET requests; no Spark jobs | Wrapper bookkeeping; environment capture runs one tiny job | Spark jobs over a bounded sample |
| **Data scope** | Only the files you pass | Runtime metadata and metrics, no rows | Plan metadata, schemas, timings, package versions, no rows | Aggregates over sampled rows; raw values only on request, redacted |
| **Limitations** | No live state | Spark Connect exposes no SparkContext, status tracker or UI URL | Optimization may merge or remove traced steps | Samples can miss rare values |

The mode is part of every incident (`incident.mode`). Functions that need a higher mode raise
`AuthorizationRequiredError` instead of escalating on their own:

```python
from wisen_sparkforensics.analyzers import DataContract, validate_contract

contract = DataContract.from_yaml("orders-contract.yaml")
validate_contract(df, contract)                  # AuthorizationRequiredError: reads data
validate_contract(df, contract, authorized=True, sample_rows=10_000)
```

## What no mode does

No mode, at any level, will:

- execute code or SQL found in evidence;
- deserialize pickle;
- restart, cancel or reconfigure applications;
- change streaming checkpoints;
- delete data;
- collect heap dumps;
- send telemetry.

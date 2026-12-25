# wisen-sparkoptimizer

[wisen-sparkoptimizer](https://pypi.org/project/wisen-sparkoptimizer/) is the companion package
for performance: why a job is *slow*, where this package answers why it *failed*. Neither depends
on the other. They exchange plain JSON.

```python
from wisen_sparkforensics.integrations.sparkoptimizer import load_optimizer_report, write_interchange

write_interchange(incident, "incident-interchange.json")        # incident summary for the optimizer
findings = load_optimizer_report("optimizer-report.json")       # optimizer findings as context
```

The interchange carries the application id, the workload and plan fingerprints, the run duration,
and the incident's id, signature, category, severity and status. The optimizer uses the
fingerprints to find the same workload in its own history. Evidence and configuration values are
not included. Optimizer findings read back
are treated as untrusted input: they are bounded in size and count and used as context, not as
evidence.

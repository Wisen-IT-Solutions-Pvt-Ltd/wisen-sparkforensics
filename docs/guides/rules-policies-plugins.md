# Rules, policies and plugins

## Write a rule in Python

```python
from wisen_sparkforensics import ForensicInvestigation, default_registry, rule
from wisen_sparkforensics.models.common import Category, Severity


@rule(
    "ORG001",
    "Few shuffle partitions for the shuffle volume",
    category=Category.CONFIGURATION,
    severity=Severity.MEDIUM,
    confidence=0.6,
    description="More than 100 MiB shuffled per shuffle partition.",
    requires=["events", "environment"],        # skipped, and reported as not evaluated, without them
    hypothesis="org-few-shuffle-partitions",
    remediation="Raise spark.sql.shuffle.partitions or enable AQE coalescing.",
    params={"max_mib_per_partition": 100},
)
def few_partitions(ctx):
    parts = int(ctx.conf("spark.sql.shuffle.partitions") or 200)
    per_partition = sum(s.shuffle_write_bytes for s in ctx.model.stages) / parts
    if per_partition > ctx.param("max_mib_per_partition") * 2**20:
        yield ctx.finding("application", f"{per_partition / 2**20:.0f} MiB per partition", evidence=[ctx.ev("env")])


registry = default_registry()
registry.add(few_partitions)
incident = ForensicInvestigation(registry=registry).add_event_log("app.zst").run()
```

Rule ids are 2 to 6 capitals and 3 digits. The `RuleContext` gives you:

- the execution model;
- the exception groups;
- log records, platform events and GC logs;
- the baseline and history;
- helpers that create evidence-backed findings.

A rule that raises is isolated: the trace says *error* with the exception, and the other rules
still run. `sparkforensics rules describe ORG001` prints its metadata.

## Policies in YAML

```yaml
version: 1
suppress: [PERF003]                 # never evaluate these rules
suppress_groups: [performance]
severity: {STG009: low}             # override severities
params: {SKEW001: {min_max_ms: 60000}}
environments:
  prod:
    severity: {APP002: critical}
rules:
  - id: ORG010
    name: Division by zero in a UDF
    category: data-quality
    severity: high
    when:
      message: "division by zero"   # regex on exception messages
    remediation: Validate the divisor before the UDF runs.
```

```python
from wisen_sparkforensics import ForensicInvestigation, load_policy

incident = ForensicInvestigation(policy=load_policy("policy.yaml", environment="prod")).add_event_log("app.zst").run()
```

```bash
sparkforensics investigate eventlog app.zst --policy policy.yaml
```

Declarative rules support these conditions:

- `exception_kind`: failure kind ids; `sparkforensics rules kinds` lists them;
- `message`: a regex;
- `log_signal`: `sparkforensics rules kinds --signals` lists them;
- `platform_kind`;
- `config_equals`, `config_missing`;
- `min_failed_tasks`;
- `app_failed`.

Unknown keys, failure kinds and log signals are rejected when the policy is loaded, so a typo
cannot silently disable a rule. YAML is loaded safely, with alias-bomb and duplicate-key checks,
and nothing in it is executed.

## Plugins

A plugin is an installed package with an entry point in the group `wisen_sparkforensics.plugins`:

```toml
[project.entry-points."wisen_sparkforensics.plugins"]
acme = "acme_forensics:Plugin"
```

```python
class Plugin:
    name = "acme-forensics"
    api_version = "1"                       # must match wisen_sparkforensics.plugins.PLUGIN_API_VERSION
    capabilities = ["rules", "exception-classifiers"]

    def register(self, registry):            # a PluginRegistry
        registry.add_failure_kind(...)       # FailureKind
        registry.add_signature(...)          # SignatureDefinition
        registry.add_rule(...)               # Rule
```

Plugins load only when you ask: `ForensicsConfig(load_plugins=True)` or
`PluginManager().load()`. Incompatible API versions and import errors are reported per plugin
(`manager.status`), and they do not stop the others. The group `wisen_sparkforensics.rules` can
point directly at a rule or a list of rules.

!!! warning "Plugins are not sandboxed"
    A plugin is Python code running with your permissions. Install only plugins you trust,
    as you would any other dependency.

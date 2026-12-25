"""Organization policy in YAML: suppress rules, override severities, tune parameters, add simple rules.

YAML rules are evaluated by fixed code; nothing in the file is executed.
"""

from _common import OUT, REAL
from wisen_sparkforensics import ForensicInvestigation, load_policy

policy_file = OUT / "policy.yaml"
policy_file.write_text(
    """version: 1
suppress: [PERF003]
environments:
  prod:
    severity: {APP002: critical}
rules:
  - id: ORG010
    name: Division by zero in a UDF
    category: data-quality
    severity: high
    when:
      message: "division by zero"
    remediation: Validate the divisor column before the UDF runs.
""",
    encoding="utf-8",
)
policy = load_policy(policy_file, environment="prod")
incident = ForensicInvestigation(policy=policy).add_event_log(REAL / "divide-by-zero.jsonl.gz").run()
for f in incident.findings:
    if f.rule_id in {"ORG010", "APP002"}:
        print(f.rule_id, f.severity.value, f.summary)
print("PERF003:", next(t.status for t in incident.rule_trace if t.rule_id == "PERF003"))

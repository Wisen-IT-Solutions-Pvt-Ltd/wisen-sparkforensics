# Contributing

Thank you for helping improve wisen-sparkforensics. All of these are welcome:

- failures it explains wrongly, or not at all;
- false positives;
- new rules and failure kinds;
- sanitized fixtures;
- documentation fixes.

## Reporting problems

Open an issue at https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics/issues with:

- `sparkforensics doctor` output;
- what you expected and what the tool concluded;
- the smallest evidence that shows it. A redacted bundle (`incident.export_bundle(...)`) is best,
  because raw event logs contain paths, host names and configuration.

Security problems: see [SECURITY.md](SECURITY.md). Do not open a public issue.

## Development setup

```bash
git clone https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics
cd wisen-sparkforensics
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev,spark]"
```

Spark tests need a Java version your PySpark supports: 17 or 21 for Spark 4.0. They skip when no
SparkSession can start. Set `SPARKFORENSICS_REQUIRE_SPARK=1` to make that a failure, as CI does.

### Local Spark on Windows

Hadoop needs `winutils.exe` on Windows. Without it, build the test-only filesystem shim and pass it
through `SPARKFORENSICS_TEST_SPARK_CONF`:

```bash
sh tools/winfs/build.sh            # needs a JDK and PySpark; writes tools/winfs/nopermfs.jar
export SPARKFORENSICS_TEST_SPARK_CONF='{"spark.driver.extraClassPath": "<repo>/tools/winfs/nopermfs.jar",
  "spark.hadoop.fs.file.impl": "wso.testing.NoPermissionLocalFileSystem",
  "spark.hadoop.fs.file.impl.disable.cache": "true",
  "spark.hadoop.fs.AbstractFileSystem.file.impl": "wso.testing.NoPermissionLocalFs"}'
```

The shim makes POSIX permission calls no-ops for the local filesystem. Use it for tests only.

## Checks

```bash
ruff check . && ruff format --check .
mypy
pytest                                   # unit, security, property, examples excluded; Spark tests when possible
pytest -m examples                       # every script in examples/
pytest -m performance                    # overhead budgets
python tools/evaluate_accuracy.py --check
python tools/gen_docs.py --check         # generated reference pages are current
python tests/fixtures/sanitize.py --check --machine   # before committing new fixtures
mkdocs build --strict
```

Pull requests must pass all of them. Keep coverage of the deterministic core above 90%. Today it
is 91% overall with the Spark tests included.

## Adding a rule

1. Put it in `src/wisen_sparkforensics/rules/catalog/<area>.py` with the next free id of its prefix.
2. Declare exactly the evidence it needs (`requires`) and can use (`optional`), its parameters, its
   hypothesis and role, and a remediation with a verification step.
3. Cite evidence in every finding (`ctx.ev`, `ctx.group_evidence`, `ctx.log_evidence`, ...).
   Prefer missing a finding to raising a false one. Lower `confidence` when the evidence is
   indirect, and say how it is computed (`confidence_note`).
4. Add a positive case to `tests/unit/test_rule_catalog.py`. A meta-test fails when a rule has
   none, and another fails when any rule fires on the healthy scenarios.
5. If the rule changes what an investigation concludes, run `python tools/evaluate_accuracy.py`
   and commit the updated `docs/accuracy.md`.
6. Run `python tools/gen_docs.py` to update the rule catalog page.

## Fixtures

- **Real event logs** are produced by `tests/fixtures/generate_real.py`, which runs small,
  deterministic failures with local PySpark. The script then calls `tests/fixtures/sanitize.py`,
  which replaces the user name, host name, private IP addresses, local paths and machine PATH
  listings with placeholders. Never commit a log that has not been through it. A security test
  scans every fixture.
- **Synthetic scenarios** (`tests/fixtures/generate_synthetic.py`) cover failures that local mode
  cannot produce safely, such as YARN memory kills, preemption and driver death. Label them as
  synthetic wherever they are cited.
- Labels for the accuracy evaluation are in `tests/fixtures/expected.json` and
  `tests/fixtures/synthetic/expected.json`.

## Style

- Type hints everywhere (`mypy --strict` on `src`).
- No network access or Spark jobs unless the user's mode and `authorized=True` allow them.
- Errors raised on purpose derive from `SparkForensicsError`.
- User-facing text says what was observed and what is unknown. It never guesses.

By contributing you agree that your contribution is licensed under the Apache License 2.0.

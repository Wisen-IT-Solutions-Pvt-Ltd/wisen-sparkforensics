#!/usr/bin/env sh
# Fail a CI step when a run's event log shows an incident at or above a severity.
# Exit codes: 0 nothing at or above the threshold, 10 incident found, 3 unreadable input, 2 usage error.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOG="${1:-$ROOT/tests/fixtures/eventlogs/4.0.5/healthy-baseline.jsonl.gz}"
mkdir -p "$ROOT/examples/output"
sparkforensics investigate eventlog "$LOG" --fail-on high --out "$ROOT/examples/output/ci-incident.json"
echo "no high-severity incident in $LOG"

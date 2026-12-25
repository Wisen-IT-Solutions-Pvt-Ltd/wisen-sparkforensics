"""Smoke test: every example script runs to completion (marker ``examples``; Spark ones need ``spark``)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"
NEEDS_SPARK = {"25_live_session.py", "26_trace_pipeline.py"}
SCRIPTS = sorted(p.name for p in EXAMPLES.glob("[0-9][0-9]_*.py"))

pytestmark = pytest.mark.examples


def test_there_are_at_least_thirty_examples() -> None:
    assert len(SCRIPTS) + len(list(EXAMPLES.glob("[0-9][0-9]_*.sh"))) >= 30


@pytest.mark.parametrize("script", SCRIPTS)
def test_example_runs(script: str) -> None:
    if script in NEEDS_SPARK:
        pytest.importorskip("pyspark")
        if not (shutil.which("java") or os.environ.get("JAVA_HOME")):
            pytest.skip("needs a Java runtime")
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "COLUMNS": "120"}
    r = subprocess.run(  # noqa: S603 - runs this repository's own example scripts
        [sys.executable, script], cwd=EXAMPLES, env=env, capture_output=True, text=True, timeout=600, check=False
    )
    assert r.returncode == 0, f"{script} failed:\n{r.stdout[-2000:]}\n{r.stderr[-4000:]}"


@pytest.mark.parametrize("script", sorted(p.name for p in EXAMPLES.glob("[0-9][0-9]_*.sh")))
def test_shell_example_runs(script: str) -> None:
    sh = shutil.which("sh")
    cli = shutil.which("sparkforensics", path=str(Path(sys.executable).parent)) or shutil.which("sparkforensics")
    if not sh or not cli:
        pytest.skip("needs sh and the sparkforensics command")
    env = {**os.environ, "PATH": f"{Path(cli).parent}{os.pathsep}{os.environ.get('PATH', '')}"}
    r = subprocess.run([sh, script], cwd=EXAMPLES, env=env, capture_output=True, text=True, timeout=600, check=False)  # noqa: S603
    assert r.returncode == 0, f"{script} failed:\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}"

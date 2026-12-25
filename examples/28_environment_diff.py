"""Capture the Python environment and compare it with the one from the last good run."""

from wisen_sparkforensics.analyzers import capture_environment, diff_environments

now = capture_environment()
print("python", now["python"], "|", len(now["packages"]), "packages")

last_good = {"python": "3.11.9", "packages": {"pyarrow": "15.0.2", "pandas": "2.2.2"}}
current = {"python": "3.12.4", "packages": {"pyarrow": "17.0.0", "pandas": "2.2.2", "polars": "1.2.0"}}
d = diff_environments(last_good, current)
print("python changed:", d.python_changed)
print("package versions changed:", d.changed)
print("added:", d.added, "| removed:", d.removed)

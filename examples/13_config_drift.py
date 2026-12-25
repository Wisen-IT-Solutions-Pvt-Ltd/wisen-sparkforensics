"""Configuration drift between two runs, with volatile keys ignored and deprecated keys flagged."""

from wisen_sparkforensics.drift import classify_key, compare_configs, deprecated_in

before = {"spark.executor.memory": "8g", "spark.sql.shuffle.partitions": "400", "spark.app.id": "app-1"}
after = {
    "spark.executor.memory": "4g",
    "spark.sql.shuffle.partitions": "400",
    "spark.app.id": "app-2",
    "spark.blacklist.enabled": "true",
}

drift = compare_configs(before, after)
for change in drift.changed:
    area, risk = classify_key(change.key)
    print(f"{change.key}: {change.before} -> {change.after}  (area={area}, risk={risk})")
print("added:", drift.added)
for item in deprecated_in(after, "3.5.1"):
    print("deprecated:", item)

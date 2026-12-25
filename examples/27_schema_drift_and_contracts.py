"""Data contracts and schema drift: catch the type change that broke a downstream job."""

from _common import OUT
from wisen_sparkforensics.analyzers import DataContract, SchemaHistory, compare_schemas

ID = {"name": "id", "type": "long", "nullable": False}
v1 = {"type": "struct", "fields": [ID, {"name": "amount", "type": "decimal(10,2)", "nullable": True}]}
v2 = {
    "type": "struct",
    "fields": [
        ID,
        {"name": "amount", "type": "string", "nullable": True},
        {"name": "currency", "type": "string", "nullable": True},
    ],
}

diff = compare_schemas(v1, v2)
print("compatible:", diff.compatible, "| type changes:", diff.type_changed, "| added:", diff.added)

(OUT / "schema-history.json").unlink(missing_ok=True)
history = SchemaHistory(OUT / "schema-history.json")
history.record("orders", v1)
history.record("orders", v2)
print("recorded changes:", len(history.changes("orders")))

(OUT / "orders-contract.yaml").write_text(
    "dataset: orders\nmax_null_fraction: 0.01\ncolumns:\n  - name: id\n    nullable: false\n"
    "  - name: amount\n    min: 0\n",
    encoding="utf-8",
)
contract = DataContract.from_yaml(OUT / "orders-contract.yaml")
print("contract columns:", [c.name for c in contract.columns])
print("validate_contract(df, contract, authorized=True) checks a bounded sample (deep mode only).")

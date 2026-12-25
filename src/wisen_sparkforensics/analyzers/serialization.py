"""Serialization failure context: which object or class could not be (de)serialized.

Information comes from the error text only (``Serialization stack:`` sections of
``NotSerializableException``, pickling messages, Kryo messages). No serialized payload is ever
deserialized during an investigation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_NOT_SERIALIZABLE = re.compile(r"NotSerializableException: (?P<cls>[\w.$]+)")
_SER_STACK_OBJ = re.compile(r"- object not serializable \(class: (?P<cls>[\w.$]+)")
_SER_STACK_FIELD = re.compile(r"- field \(class: (?P<owner>[\w.$]+), name: (?P<name>[\w$]+), type: (?P<type>[^)]+)\)")
_PICKLE = re.compile(r"(?:cannot pickle|Can't pickle) '?(?P<obj>[\w.<> ]+?)'?(?: object|:|$)", re.I)
_PICKLE_LOCAL = re.compile(r"Can't pickle local object '(?P<obj>[^']+)'")
_KRYO_CLASS = re.compile(r"Class is not registered: (?P<cls>[\w.$\[\]]+)")
_KRYO_BUF = re.compile(r"Buffer overflow\. Available: (?P<avail>\d+), required: (?P<req>\d+)")

_SUGGESTIONS = {
    "spark-object": "SparkSession, SparkContext and DataFrames exist only on the driver; do not reference them inside UDFs "
    "or map functions. Pass plain values or broadcast variables instead.",
    "connection": "Create clients and connections inside mapPartitions/foreachPartition so each executor opens its own.",
    "lock": "Locks, threads and file handles cannot be pickled; create them inside the function.",
    "local-function": "Nested or lambda-captured objects defined inside other functions may not pickle; move them to module level.",
    "kryo-register": "Register the class in spark.kryo.classesToRegister or turn off spark.kryo.registrationRequired.",
    "kryo-buffer": "Raise spark.kryoserializer.buffer.max above the required size (max 2047m) or reduce record size.",
}


@dataclass
class SerializationContext:
    problem_class: str | None = None
    field_path: list[str] = field(default_factory=list)
    python_object: str | None = None
    kryo_class: str | None = None
    kryo_required_bytes: int | None = None
    suggestion_keys: list[str] = field(default_factory=list)

    @property
    def suggestions(self) -> list[str]:
        return [_SUGGESTIONS[k] for k in self.suggestion_keys]

    def to_dict(self) -> dict[str, Any]:
        return {**self.__dict__, "suggestions": self.suggestions}


def serialization_context(text: str) -> SerializationContext:
    ctx = SerializationContext()
    m = _SER_STACK_OBJ.search(text) or _NOT_SERIALIZABLE.search(text)
    if m:
        ctx.problem_class = m.group("cls")
    ctx.field_path = [
        f"{f.group('owner')}.{f.group('name')}: {f.group('type')}" for f in _SER_STACK_FIELD.finditer(text)
    ][:10]
    pm = _PICKLE_LOCAL.search(text) or _PICKLE.search(text)
    if pm:
        ctx.python_object = pm.group("obj").strip()
    km = _KRYO_CLASS.search(text)
    if km:
        ctx.kryo_class = km.group("cls")
        ctx.suggestion_keys.append("kryo-register")
    bm = _KRYO_BUF.search(text)
    if bm:
        ctx.kryo_required_bytes = int(bm.group("req"))
        ctx.suggestion_keys.append("kryo-buffer")
    probe = " ".join(x for x in (ctx.problem_class, ctx.python_object, text[:2000]) if x).lower()
    if any(s in probe for s in ("sparksession", "sparkcontext", "dataframe", "context_only_valid_on_driver")):
        ctx.suggestion_keys.append("spark-object")
    if any(s in probe for s in ("socket", "connection", "client", "session", "cursor", "engine")):
        ctx.suggestion_keys.append("connection")
    if any(s in probe for s in ("lock", "thread", "_io.", "file")):
        ctx.suggestion_keys.append("lock")
    if "local object" in probe or "<lambda>" in probe:
        ctx.suggestion_keys.append("local-function")
    ctx.suggestion_keys = list(dict.fromkeys(ctx.suggestion_keys))
    return ctx

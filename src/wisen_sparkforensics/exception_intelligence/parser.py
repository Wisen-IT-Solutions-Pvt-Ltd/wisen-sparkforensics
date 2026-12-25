"""Stack-trace parsing for Java, Scala, Python, Py4J and Spark's nested failure messages.

Handles:

* Java/Scala ``Throwable.printStackTrace`` output: ``Caused by:``, ``Suppressed:`` (with their
  tab-indented nesting) and ``... N more`` elisions;
* Python tracebacks, including chained ones ("The above exception was the direct cause...",
  "During handling of the above exception...");
* ``org.apache.spark.api.python.PythonException`` whose message embeds a Python traceback;
* ``py4j.protocol.Py4JJavaError`` with its ``: <java exception>`` continuation;
* ``SparkException: Job aborted due to stage failure ... most recent failure: Lost task ...: <cause>``;
* Spark error classes (``[DIVIDE_BY_ZERO]``) and ``SQLSTATE`` codes in messages.

The parser never evaluates anything it reads.
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field
from typing import Any

JAVA_HEADER = re.compile(
    r"^(?P<indent>\s*)(?:Exception in thread \"[^\"]*\"\s+)?(?:(?P<rel>Caused by|Suppressed):\s+)?"
    r"(?P<cls>(?:[A-Za-z_$][\w$]*\.)+[A-Za-z_$][\w$]*)(?::\s?(?P<msg>.*))?$"
)
JAVA_FRAME = re.compile(
    r"^\s*at (?:[\w.-]+(?:@[\w.-]+)?/)?(?P<cls>[\w$.<>]+)\.(?P<method>[\w$<>-]+)\((?P<loc>[^)]*)\)\s*$"
)
JAVA_MORE = re.compile(r"^\s*\.\.\. (?P<n>\d+) (?:more|common frames omitted)\s*$")
PY_TRACEBACK = "Traceback (most recent call last):"
PY_FRAME = re.compile(r'^\s*File "(?P<file>[^"]+)", line (?P<line>\d+)(?:, in (?P<func>.+))?\s*$')
PY_EXC_LINE = re.compile(r"^(?P<cls>[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)*)(?::\s?(?P<msg>.*))?$")
PY_CAUSE = "The above exception was the direct cause of the following exception:"
PY_CONTEXT = "During handling of the above exception, another exception occurred:"
ERROR_CLASS = re.compile(r"\[(?P<cls>[A-Z][A-Z0-9_]+(?:\.[A-Z0-9_]+)*)\]")
SQL_STATE = re.compile(r"SQLSTATE:\s*(?P<state>[0-9A-Z]{5})")
MOST_RECENT = re.compile(
    r"most recent failure: Lost task (?P<task>[\d.]+) in stage (?P<stage>[\d.]+) \(TID (?P<tid>\d+)\)"
    r"(?: \((?P<where>[^)]*)\))?: (?P<rest>.*)",
    re.DOTALL,
)
_MAX_MESSAGE = 4000
_MAX_FRAMES = 300

FRAMEWORK_PREFIXES = (
    "java.",
    "javax.",
    "jdk.",
    "sun.",
    "com.sun.",
    "scala.",
    "org.apache.spark.",
    "org.apache.hadoop.",
    "org.apache.parquet.",
    "org.apache.orc.",
    "org.apache.arrow.",
    "org.apache.kafka.",
    "org.apache.hive.",
    "org.apache.iceberg.",
    "io.delta.",
    "com.databricks.",
    "io.netty.",
    "py4j.",
    "com.esotericsoftware.",
    "com.fasterxml.",
    "com.google.",
    "org.codehaus.",
    "org.glassfish.",
    "org.eclipse.jetty.",
    "org.sparkproject.",
    "com.amazonaws.",
    "software.amazon.",
    "com.microsoft.azure.",
    "org.slf4j.",
    "org.apache.log4j.",
    "org.apache.logging.",
    "org.xerial.",
    "net.razorvine.",
)
_PY_FRAMEWORK = re.compile(
    r"(?:^|[\\/])(?:pyspark|py4j|site-packages|dist-packages|lib[\\/]python\d|importlib|concurrent|asyncio|"
    r"pandas|pyarrow|numpy|cloudpickle|threading\.py|socketserver\.py|runpy\.py)(?:[\\/.]|$)"
)


@dataclass
class StackFrame:
    language: str  # java, python
    module: str  # declaring class (Java) or file (Python)
    function: str
    location: str = ""  # "File.java:12" or line number
    line: int | None = None
    code: str | None = None
    user_code: bool = False

    def normalized(self) -> str:
        if self.language == "python":
            mod = self.module.replace("\\", "/").rsplit("/", 1)[-1]
            return f"py:{mod}:{self.function}"
        cls = re.sub(r"\$\$Lambda.*|\$anonfun\$.*|\$\d+$", "", self.module)
        return f"jvm:{cls}.{self.function}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "language": self.language,
            "module": self.module,
            "function": self.function,
            "location": self.location,
            "line": self.line,
            "user_code": self.user_code,
        }


@dataclass
class ParsedException:
    language: str  # java, python
    class_name: str
    message: str = ""
    frames: list[StackFrame] = field(default_factory=list)
    cause: ParsedException | None = None
    suppressed: list[ParsedException] = field(default_factory=list)
    is_context: bool = False  # Python "during handling of" (implicit) rather than "direct cause"
    omitted_frames: int = 0
    error_class: str | None = None
    sql_state: str | None = None
    task: dict[str, str] | None = None  # from "most recent failure: Lost task ..."
    _indent: int = 0

    @property
    def simple_name(self) -> str:
        return self.class_name.rsplit(".", 1)[-1].rsplit("$", 1)[-1]

    def chain(self) -> list[ParsedException]:
        out: list[ParsedException] = []
        seen: set[int] = set()
        cur: ParsedException | None = self
        while cur is not None and id(cur) not in seen and len(out) < 50:
            seen.add(id(cur))
            out.append(cur)
            cur = cur.cause
        return out

    def all_exceptions(self) -> list[ParsedException]:
        """The chain plus suppressed exceptions (and their chains)."""
        out: list[ParsedException] = []
        for exc in self.chain():
            out.append(exc)
            for sup in exc.suppressed:
                out.extend(sup.all_exceptions())
        return out

    @property
    def root_cause(self) -> ParsedException:
        return self.chain()[-1]

    @property
    def error_classes(self) -> list[str]:
        return [e.error_class for e in self.all_exceptions() if e.error_class]

    def user_frames(self) -> list[StackFrame]:
        return [f for e in self.chain() for f in e.frames if f.user_code]

    def to_dict(self) -> dict[str, Any]:
        return {
            "language": self.language,
            "class_name": self.class_name,
            "message": self.message,
            "error_class": self.error_class,
            "sql_state": self.sql_state,
            "frames": [f.to_dict() for f in self.frames[:40]],
            "omitted_frames": self.omitted_frames,
            "is_context": self.is_context,
            "task": self.task,
            "suppressed": [s.to_dict() for s in self.suppressed[:5]],
            "cause": self.cause.to_dict() if self.cause is not None else None,
        }


def is_framework_class(cls: str) -> bool:
    return cls.startswith(FRAMEWORK_PREFIXES)


def is_framework_file(path: str) -> bool:
    return bool(_PY_FRAMEWORK.search(path)) or path.startswith("<")


def _enrich(exc: ParsedException) -> None:
    m = ERROR_CLASS.search(exc.message[:300])
    if m and m.start() < 40:
        exc.error_class = m.group("cls")
    s = SQL_STATE.search(exc.message)
    if s:
        exc.sql_state = s.group("state")


def _new_java(m: re.Match[str]) -> ParsedException:
    exc = ParsedException(language="java", class_name=m.group("cls"), message=(m.group("msg") or "").strip())
    exc._indent = len(m.group("indent").expandtabs(1))
    return exc


def _plausible_java_class(cls: str) -> bool:
    last = cls.rsplit(".", 1)[-1]
    return bool(last[:1].isupper()) and not cls.endswith((".py", ".java", ".scala"))


def parse_stack_trace(text: str) -> ParsedException | None:
    """Parse the outermost exception (with its cause chain) from free text. ``None`` if none found."""
    if not text or not text.strip():
        return None
    lines = text.replace("\r\n", "\n").split("\n")
    blocks: list[tuple[str | None, ParsedException]] = []  # (relation, block)
    cur: ParsedException | None = None
    mode: str | None = None  # java, py-frames, py-msg, driver
    pending_py_rel: str | None = None
    last_frame: StackFrame | None = None
    driver_block: ParsedException | None = None
    embed_parent: dict[int, ParsedException] = {}

    for raw in lines:
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped:
            if mode == "py-msg":
                mode = None
            continue
        if stripped == PY_CAUSE:
            pending_py_rel = "py-cause"
            mode = None
            continue
        if stripped == PY_CONTEXT:
            pending_py_rel = "py-context"
            mode = None
            continue
        if stripped.endswith(PY_TRACEBACK):
            is_py4j = stripped.startswith(": ")
            body = stripped[2:] if is_py4j else stripped
            prefix = body[: -len(PY_TRACEBACK)].rstrip().rstrip(":").rstrip()
            jm = JAVA_HEADER.match(prefix) if prefix else None
            if jm is not None and _plausible_java_class(jm.group("cls")):
                java = _new_java(jm)
                rel = "py4j" if is_py4j else (jm.group("rel") or (None if not blocks else "java-cause"))
                blocks.append((rel, java))
                cur = ParsedException(language="python", class_name="")
                embed_parent[id(cur)] = java
                blocks.append(("embedded-python", cur))
            else:
                cur = ParsedException(language="python", class_name="")
                blocks.append((pending_py_rel, cur))
            pending_py_rel = None
            mode = "py-frames"
            last_frame = None
            continue
        if mode == "py-frames" and cur is not None:
            pm = PY_FRAME.match(line)
            if pm:
                f = StackFrame(
                    language="python",
                    module=pm.group("file"),
                    function=(pm.group("func") or "?").strip(),
                    location=f"line {pm.group('line')}",
                    line=int(pm.group("line")),
                )
                f.user_code = not is_framework_file(f.module)
                if len(cur.frames) < _MAX_FRAMES:
                    cur.frames.append(f)
                last_frame = f
                continue
            if line.startswith((" ", "\t")):
                if last_frame is not None and last_frame.code is None and not set(stripped) <= {"^", "~", " "}:
                    last_frame.code = stripped[:200]
                continue
            em = PY_EXC_LINE.match(stripped)
            if em:
                cur.class_name = em.group("cls")
                cur.message = (em.group("msg") or "").strip()
                mode = "py-msg"
                continue
        if (
            stripped.startswith(": ")
            and (jm := JAVA_HEADER.match(stripped[2:]))
            and _plausible_java_class(jm.group("cls"))
        ):
            cur = _new_java(jm)
            blocks.append(("py4j", cur))
            mode = "java"
            continue
        fm = JAVA_FRAME.match(line)
        if fm:
            target = driver_block if mode == "driver" and driver_block is not None else cur
            if mode in ("py-msg", None) and cur is not None and id(cur) in embed_parent:
                target = cur = embed_parent[id(cur)]
            if target is not None:
                f = StackFrame(
                    language="java",
                    module=fm.group("cls"),
                    function=fm.group("method"),
                    location=fm.group("loc"),
                )
                loc = fm.group("loc").rsplit(":", 1)
                if len(loc) == 2 and loc[1].isdigit():
                    f.line = int(loc[1])
                f.user_code = not is_framework_class(f.module)
                if len(target.frames) < _MAX_FRAMES:
                    target.frames.append(f)
            if mode in ("py-msg", None):
                mode = "java"
            continue
        mm = JAVA_MORE.match(line)
        if mm:
            if cur is not None:
                cur.omitted_frames += int(mm.group("n"))
            continue
        if stripped == "Driver stacktrace:":
            driver_block = blocks[0][1] if blocks else None
            mode = "driver"
            continue
        jm = JAVA_HEADER.match(line)
        if jm and _plausible_java_class(jm.group("cls")) and (jm.group("rel") or mode != "py-msg" or not cur):
            if mode == "py-frames":
                pass  # an unusual exception line inside a traceback: treat as continuation below
            else:
                rel = jm.group("rel")
                exc = _new_java(jm)
                if rel is None and blocks and mode in ("java", "driver", "py-msg"):
                    # a bare header after a Java exception: Spark prints the task failure again
                    rel = "java-repeat"
                blocks.append((rel, exc))
                cur = exc
                mode = "java"
                last_frame = None
                continue
        # continuation of the current message
        if cur is not None and not cur.frames and len(cur.message) < _MAX_MESSAGE:
            cur.message = (cur.message + "\n" + stripped) if cur.message else stripped

    if not blocks:
        return None
    for _, b in blocks:
        b.message = b.message[:_MAX_MESSAGE]
        if not b.class_name:
            b.class_name = "UnknownPythonException"
        _enrich(b)
    return _assemble(blocks)


def _assemble(blocks: list[tuple[str | None, ParsedException]]) -> ParsedException:
    root = blocks[0][1]
    outer = root
    chain_tail: dict[int, ParsedException] = {root._indent: root}
    prev: ParsedException = root
    for rel, b in blocks[1:]:
        if rel == "Caused by":
            parent = chain_tail.get(b._indent) or _last_in_chain(outer)
            tail = _last_in_chain(parent)
            if tail is not b:
                tail.cause = b
            chain_tail[b._indent] = b
        elif rel == "Suppressed":
            target = _enclosing(chain_tail, b._indent) or prev
            target.suppressed.append(b)
            chain_tail[b._indent] = b
        elif rel == "embedded-python":
            prev.cause = b
        elif rel == "py4j":
            _last_in_chain(prev).cause = b
        elif rel in ("py-cause", "py-context"):
            b.cause = outer
            b.is_context = rel == "py-context"
            outer = b
        elif rel == "java-cause":
            _last_in_chain(outer).cause = b
        elif rel == "java-repeat":
            tail = _last_in_chain(outer)
            if tail.class_name != b.class_name:
                tail.cause = b
            else:
                if not tail.frames:
                    tail.frames = b.frames
                b = tail
            chain_tail[b._indent] = b
        else:  # an unrelated top-level exception: keep the first as outer, chain the rest
            _last_in_chain(outer).cause = b
        prev = b
    _embedded_task_failure(outer)
    return _dedupe_chain(outer)


def _dedupe_chain(outer: ParsedException) -> ParsedException:
    """Spark repeats the task failure (in the message, then as ``Caused by``). Keep the later copy."""
    chain = outer.chain()
    keys = [(e.class_name, e.message[:300]) for e in chain]
    keep: list[ParsedException] = []
    for i, exc in enumerate(chain):
        later = [j for j in range(i + 1, len(chain)) if keys[j] == keys[i]]
        if later and i > 0:
            twin = chain[later[0]]
            if len(exc.frames) > len(twin.frames):
                twin.frames = exc.frames
            continue
        keep.append(exc)
    for a, b in itertools.pairwise(keep):
        a.cause = b
    if keep:
        keep[-1].cause = None
    return keep[0] if keep else outer


def _last_in_chain(exc: ParsedException) -> ParsedException:
    return exc.chain()[-1]


def _enclosing(tails: dict[int, ParsedException], indent: int) -> ParsedException | None:
    lower = [k for k in tails if k < indent]
    return tails[max(lower)] if lower else None


def _embedded_task_failure(outer: ParsedException) -> None:
    """``Job aborted ... most recent failure: Lost task ...: <exception>`` without a ``Caused by``."""
    for exc in outer.chain():
        m = MOST_RECENT.search(exc.message)
        if not m:
            continue
        where = m.group("where") or ""
        exc.task = {"task": m.group("task"), "stage": m.group("stage"), "tid": m.group("tid")}
        em = re.search(r"executor (?P<exec>\S+)$", where)
        if em:
            exc.task["executor"] = em.group("exec")
        if exc.cause is None:
            rest = m.group("rest").split("\nDriver stacktrace:")[0]
            inner = parse_stack_trace(rest)
            if inner is not None and inner.class_name != exc.class_name:
                exc.cause = inner
        break


def from_python_exception(exc: BaseException) -> ParsedException:
    """Parse a live Python exception, using PySpark's structured error fields when present."""
    import traceback

    text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    parsed = parse_stack_trace(text) or ParsedException(
        language="python", class_name=f"{type(exc).__module__}.{type(exc).__name__}", message=str(exc)[:_MAX_MESSAGE]
    )
    for attr, target in (
        ("getErrorClass", "error_class"),
        ("getCondition", "error_class"),
        ("getSqlState", "sql_state"),
    ):
        fn = getattr(exc, attr, None)
        if callable(fn):
            try:
                value = fn()
            except Exception:  # noqa: BLE001 - structured fields are optional; the text parse stands
                value = None
            if value:
                setattr(parsed, target, str(value))
    java = getattr(exc, "java_exception", None)
    if java is not None and parsed.cause is None:
        try:
            jtext = str(java)
        except Exception:  # noqa: BLE001 - the gateway may be gone; keep the Python view
            jtext = ""
        inner = parse_stack_trace(jtext)
        if inner is not None:
            parsed.cause = inner
    return parsed

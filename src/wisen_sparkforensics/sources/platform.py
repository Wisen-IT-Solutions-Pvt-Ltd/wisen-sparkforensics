"""Infrastructure evidence: Kubernetes, YARN, Databricks, EMR, Dataproc and generic platform events.

All adapters read exported JSON (``kubectl get events -o json``, ``kubectl get pods -o json``,
YARN ResourceManager REST responses, Databricks ``clusters/events`` responses, ``aws emr
describe-cluster`` / ``gcloud dataproc clusters describe`` output) or call read-only APIs when the
optional client is installed. Nothing here can modify infrastructure.

Validation status: the Kubernetes and YARN parsers are tested against documented response
formats; the Databricks, EMR and Dataproc parsers follow the providers' documented JSON and have
not been run against live environments.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..exceptions import OptionalDependencyError
from ..security.redaction import DEFAULT_REDACTOR, Redactor
from ..security.safe_io import iter_json_records, load_json_limited
from ..utils.units import parse_iso_ms

#: Exit codes and what they do (and do not) prove.
EXIT_CODES: dict[int, tuple[str, str]] = {
    50: ("spark-uncaught-exception", "Spark executor exited after an uncaught exception (ExecutorExitCode 50)."),
    51: ("spark-uncaught-exception-twice", "Uncaught exception while handling an uncaught exception (51)."),
    52: ("spark-oom", "Spark executor exited because of an OutOfMemoryError (ExecutorExitCode 52)."),
    53: ("spark-disk-store", "DiskStore failed to create a local directory (ExecutorExitCode 53)."),
    56: ("spark-heartbeat-failure", "Executor gave up after repeated heartbeat failures (ExecutorExitCode 56)."),
    134: ("sigabrt", "Process aborted (SIGABRT): often a JVM crash with an hs_err file."),
    137: (
        "sigkill",
        "Process killed with SIGKILL (137). OOM killers, container limits, preemption and manual kills "
        "all produce this; the code alone does not say which.",
    ),
    139: ("sigsegv", "Segmentation fault (SIGSEGV), usually native code (Python extensions, JNI)."),
    143: (
        "sigterm",
        "Process terminated with SIGTERM (143): orderly shutdown, decommission, preemption or a kill request.",
    ),
    -100: ("yarn-aborted", "YARN released the container or lost its node (ContainerExitStatus.ABORTED)."),
    -101: ("yarn-disks-failed", "YARN node's local disks failed (DISKS_FAILED)."),
    -102: ("yarn-preempted", "YARN preempted the container (PREEMPTED)."),
    -103: ("yarn-vmem", "YARN killed the container for exceeding virtual memory (KILLED_EXCEEDED_VMEM)."),
    -104: ("yarn-pmem", "YARN killed the container for exceeding physical memory (KILLED_EXCEEDED_PMEM)."),
    -105: ("yarn-killed-by-am", "The application master requested the kill (KILLED_BY_APPMASTER)."),
    -106: ("yarn-killed-by-rm", "The ResourceManager killed the container (KILLED_BY_RESOURCEMANAGER)."),
    -107: ("yarn-after-completion", "Killed after the application completed (KILLED_AFTER_APP_COMPLETION)."),
}
_EXIT_RX = re.compile(r"(?:exit (?:code|status)|exitCode|exit_code|Exit status)[:= ]+\s*(?P<code>-?\d+)", re.IGNORECASE)


def exit_codes_in(text: str) -> list[int]:
    return [int(m.group("code")) for m in _EXIT_RX.finditer(text or "")]


@dataclass
class PlatformEvent:
    platform: str  # kubernetes, yarn, databricks, emr, dataproc, generic
    kind: str  # normalized: oom-killed, evicted, node-not-ready, preempted, quota-exceeded, scheduling-failed, ...
    reason: str
    message: str
    time_ms: int | None
    target: str = ""  # pod / container / node name
    executor_id: str | None = None
    host: str | None = None
    exit_code: int | None = None
    count: int = 1
    attributes: dict[str, Any] = field(default_factory=dict)


# reason -> normalized kind
_K8S_REASONS = {
    "OOMKilled": "oom-killed",
    "Evicted": "evicted",
    "Preempting": "preempted",
    "Preempted": "preempted",
    "NodeNotReady": "node-not-ready",
    "NodeLost": "node-lost",
    "NodeHasDiskPressure": "disk-pressure",
    "EvictionThresholdMet": "disk-pressure",
    "FreeDiskSpaceFailed": "disk-pressure",
    "NodeHasInsufficientMemory": "memory-pressure",
    "SystemOOM": "oom-killed",
    "FailedScheduling": "scheduling-failed",
    "FailedCreate": "create-failed",
    "ExceededQuota": "quota-exceeded",
    "ErrImagePull": "image-pull-failed",
    "ImagePullBackOff": "image-pull-failed",
    "BackOff": "crash-loop",
    "Killing": "killing",
    "ScaleDown": "scale-down",
    "TriggeredScaleUp": "scale-up",
    "NotTriggerScaleUp": "scale-up-failed",
    "Unhealthy": "unhealthy",
    "FailedMount": "mount-failed",
    "Error": "container-error",
    "DeadlineExceeded": "deadline-exceeded",
    "Shutdown": "node-shutdown",
    "TerminationByKubelet": "node-shutdown",
}
_EXEC_FROM_POD = re.compile(r"-exec-(?P<id>\d+)$")


class PlatformEvidence:
    """Accumulates platform events from any number of exports."""

    def __init__(self, redactor: Redactor | None = None, max_events: int = 20000) -> None:
        self.redactor = redactor or DEFAULT_REDACTOR
        self.events: list[PlatformEvent] = []
        self.max_events = max_events
        self.sources: list[str] = []
        self.dropped = 0

    def _add(self, ev: PlatformEvent) -> None:
        ev.message = self.redactor.redact_text(ev.message)[:2000]
        if len(self.events) < self.max_events:
            self.events.append(ev)
        else:
            self.dropped += 1

    def of_kind(self, *kinds: str) -> list[PlatformEvent]:
        return [e for e in self.events if e.kind in kinds]

    # ------------------------------------------------------------------ loading
    def load(self, path: str | Path) -> str:
        """Detect the export format and load it. Returns the detected platform."""
        p = Path(path)
        doc = load_json_limited(p) if p.suffix in (".json", ".gz") else None
        if doc is None:
            records = list(iter_json_records(p))
            return self.load_generic(records, source=p.name)
        platform = detect_platform(doc)
        self.sources.append(f"{platform}:{p.name}")
        if platform == "kubernetes-events":
            self.load_k8s_events(doc)
        elif platform == "kubernetes-pods":
            self.load_k8s_pods(doc)
        elif platform == "yarn":
            self.load_yarn(doc)
        elif platform == "databricks":
            self.load_databricks(doc)
        elif platform == "emr":
            self.load_emr(doc)
        elif platform == "dataproc":
            self.load_dataproc(doc)
        else:
            self.load_generic(doc if isinstance(doc, list) else [doc], source=p.name)
        return platform

    def load_k8s_events(self, doc: dict[str, Any] | list[Any]) -> None:
        items = doc.get("items", []) if isinstance(doc, dict) else doc
        for it in items:
            if not isinstance(it, dict):
                continue
            obj = it.get("involvedObject") or it.get("regarding") or {}
            reason = str(it.get("reason", ""))
            name = str(obj.get("name", ""))
            ts = (
                it.get("lastTimestamp")
                or it.get("eventTime")
                or it.get("firstTimestamp")
                or (it.get("metadata") or {}).get("creationTimestamp")
            )
            msg = str(it.get("message") or it.get("note") or "")
            kind = _K8S_REASONS.get(reason, "other")
            if kind == "other" and re.search(r"OOMKilled|out of memory", msg, re.I):
                kind = "oom-killed"
            if kind in ("killing", "other") and re.search(r"preempt", msg, re.I):
                kind = "preempted"
            m = _EXEC_FROM_POD.search(name)
            self._add(
                PlatformEvent(
                    platform="kubernetes",
                    kind=kind,
                    reason=reason,
                    message=msg,
                    time_ms=parse_iso_ms(str(ts)) if ts else None,
                    target=f"{obj.get('kind', '')}/{name}",
                    executor_id=m.group("id") if m else None,
                    host=(it.get("source") or {}).get("host") or it.get("reportingInstance"),
                    count=int(it.get("count") or (it.get("series") or {}).get("count") or 1),
                    attributes={"type": it.get("type"), "namespace": obj.get("namespace")},
                )
            )

    def load_k8s_pods(self, doc: dict[str, Any]) -> None:
        for pod in doc.get("items", []) if isinstance(doc, dict) else []:
            meta = pod.get("metadata") or {}
            labels = meta.get("labels") or {}
            name = str(meta.get("name", ""))
            exec_id = labels.get("spark-exec-id")
            if exec_id is None:
                m = _EXEC_FROM_POD.search(name)
                exec_id = m.group("id") if m else None
            role = labels.get("spark-role", "")
            status = pod.get("status") or {}
            node = (pod.get("spec") or {}).get("nodeName")
            if status.get("reason") == "Evicted":
                self._add(
                    PlatformEvent(
                        "kubernetes",
                        "evicted",
                        "Evicted",
                        str(status.get("message", "")),
                        None,
                        target=f"Pod/{name}",
                        executor_id=exec_id,
                        host=node,
                        attributes={"role": role},
                    )
                )
            for cs in status.get("containerStatuses") or []:
                for state_key in ("state", "lastState"):
                    term = ((cs.get(state_key) or {}).get("terminated")) or None
                    if not term:
                        continue
                    reason = str(term.get("reason", ""))
                    code = term.get("exitCode")
                    kind = (
                        "oom-killed"
                        if reason == "OOMKilled"
                        else ("container-error" if code not in (0, None) else "completed")
                    )
                    self._add(
                        PlatformEvent(
                            "kubernetes",
                            kind,
                            reason,
                            str(
                                term.get("message") or f"container {cs.get('name')} terminated: {reason} (exit {code})"
                            ),
                            parse_iso_ms(str(term.get("finishedAt"))) if term.get("finishedAt") else None,
                            target=f"Pod/{name}",
                            executor_id=exec_id,
                            host=node,
                            exit_code=int(code) if code is not None else None,
                            attributes={"role": role, "restarts": cs.get("restartCount"), "state": state_key},
                        )
                    )

    def load_yarn(self, doc: dict[str, Any]) -> None:
        app = doc.get("app") or doc
        diag = str(app.get("diagnostics") or "")
        finished = app.get("finishedTime")
        base = PlatformEvent(
            "yarn",
            "application-" + str(app.get("finalStatus") or app.get("state") or "unknown").lower(),
            str(app.get("state", "")),
            diag,
            int(finished) if finished else None,
            target=str(app.get("id", "")),
            attributes={"queue": app.get("queue"), "attempts": app.get("runningContainers")},
        )
        self._add(base)
        for code in exit_codes_in(diag):
            kind, _ = EXIT_CODES.get(code, ("exit-code", ""))
            self._add(
                PlatformEvent(
                    "yarn", kind, f"exit {code}", diag[:500], base.time_ms, target=base.target, exit_code=code
                )
            )
        for att in (doc.get("appAttempts") or {}).get("appAttempt") or []:
            d = str(att.get("diagnostics") or "")
            if d:
                self._add(
                    PlatformEvent(
                        "yarn",
                        "attempt-failed",
                        "attempt",
                        d,
                        att.get("finishedTime") or att.get("startTime"),
                        target=str(att.get("appAttemptId") or att.get("id", "")),
                    )
                )

    def load_databricks(self, doc: dict[str, Any]) -> None:
        mapping = {
            "NODES_LOST": "node-lost",
            "DRIVER_NOT_RESPONDING": "driver-unresponsive",
            "DRIVER_UNAVAILABLE": "driver-unavailable",
            "SPARK_EXCEPTION": "spark-exception",
            "DBFS_DOWN": "storage-unavailable",
            "METASTORE_DOWN": "metastore-unavailable",
            "NODE_BLACKLISTED": "node-excluded",
            "NODE_EXCLUDED_DECOMMISSIONED": "decommissioned",
            "UPSIZE_COMPLETED": "scale-up",
            "RESIZING": "resize",
            "TERMINATING": "terminating",
            "RESTARTING": "restarting",
            "INIT_SCRIPTS_FINISHED": "init-scripts",
            "AUTOSCALING_STATS_REPORT": "autoscaling",
        }
        for ev in doc.get("events", []):
            typ = str(ev.get("type", ""))
            details = ev.get("details") or {}
            reason = details.get("reason") or {}
            msg = str(reason.get("code") or details.get("cause") or details.get("current_num_workers") or "")
            if typ == "TERMINATING" and "SPOT" in msg.upper():
                kind = "preempted"
            else:
                kind = mapping.get(typ, "other")
            self._add(
                PlatformEvent(
                    "databricks",
                    kind,
                    typ,
                    f"{typ}: {msg}",
                    ev.get("timestamp"),
                    target=str(ev.get("cluster_id", "")),
                    attributes={"details": self.redactor.redact_any(details)},
                )
            )

    def load_emr(self, doc: dict[str, Any]) -> None:
        cluster = doc.get("Cluster") or doc
        status = cluster.get("Status") or {}
        reason = status.get("StateChangeReason") or {}
        code = str(reason.get("Code", ""))
        kind = {
            "INSTANCE_FAILURE": "node-lost",
            "INSTANCE_FLEET_TIMEOUT": "capacity",
            "INTERNAL_ERROR": "platform-error",
            "VALIDATION_ERROR": "validation-error",
            "BOOTSTRAP_FAILURE": "bootstrap-failed",
            "STEP_FAILURE": "step-failed",
            "USER_REQUEST": "user-terminated",
            "ALL_STEPS_COMPLETED": "completed",
        }.get(code, "other")
        tl = status.get("Timeline") or {}
        ts = tl.get("EndDateTime") or tl.get("ReadyDateTime")
        self._add(
            PlatformEvent(
                "emr",
                kind,
                code,
                str(reason.get("Message", "")),
                parse_iso_ms(str(ts)) if isinstance(ts, str) else None,
                target=str(cluster.get("Id", "")),
            )
        )

    def load_dataproc(self, doc: dict[str, Any]) -> None:
        for st in [doc.get("status") or {}, *(doc.get("statusHistory") or [])]:
            state = str(st.get("state", ""))
            if not state:
                continue
            detail = str(st.get("detail", ""))
            kind = "error" if state == "ERROR" else ("preempted" if "preempt" in detail.lower() else state.lower())
            self._add(
                PlatformEvent(
                    "dataproc",
                    kind,
                    state,
                    detail,
                    parse_iso_ms(str(st.get("stateStartTime", ""))),
                    target=str(doc.get("clusterName", "")),
                )
            )

    def load_generic(self, records: Iterable[Any], *, source: str = "generic") -> str:
        """JSON objects with at least ``kind``/``reason`` and ``message``; optional ``time``, ``target``, ``executor_id``."""
        for r in records:
            if not isinstance(r, dict):
                continue
            ts = r.get("time") or r.get("timestamp")
            t = parse_iso_ms(ts) if isinstance(ts, str) else (int(ts) if isinstance(ts, int | float) else None)
            self._add(
                PlatformEvent(
                    str(r.get("platform", "generic")),
                    str(r.get("kind") or r.get("reason") or "other"),
                    str(r.get("reason", "")),
                    str(r.get("message", "")),
                    t,
                    target=str(r.get("target", "")),
                    executor_id=str(r["executor_id"]) if r.get("executor_id") is not None else None,
                    host=r.get("host"),
                    exit_code=int(r["exit_code"]) if r.get("exit_code") is not None else None,
                )
            )
        self.sources.append(f"generic:{source}")
        return "generic"

    # ------------------------------------------------------------------ live, read-only
    def fetch_kubernetes(self, namespace: str, app_id: str | None = None) -> None:  # pragma: no cover - needs a cluster
        """List events and Spark pods with the official client (read-only ``list_*`` calls only)."""
        try:
            from kubernetes import client, config
        except ImportError as exc:
            raise OptionalDependencyError("Reading Kubernetes events", "kubernetes", "kubernetes") from exc
        config.load_config()
        api = client.CoreV1Api()
        selector = f"spark-app-selector={app_id}" if app_id else "spark-role"
        pods = api.list_namespaced_pod(namespace, label_selector=selector).to_dict()
        self.load_k8s_pods({"items": [_camel(p) for p in pods.get("items", [])]})
        events = api.list_namespaced_event(namespace).to_dict()
        self.load_k8s_events({"items": [_camel(e) for e in events.get("items", [])]})
        self.sources.append(f"kubernetes-api:{namespace}")


def detect_platform(doc: Any) -> str:
    if isinstance(doc, dict):
        items = doc.get("items")
        kind = str(doc.get("kind", ""))
        if kind in ("EventList",) or (
            isinstance(items, list) and items and isinstance(items[0], dict) and "involvedObject" in items[0]
        ):
            return "kubernetes-events"
        if kind == "PodList" or (
            isinstance(items, list) and items and isinstance(items[0], dict) and "spec" in items[0]
        ):
            return "kubernetes-pods"
        if "app" in doc and isinstance(doc["app"], dict) and "finalStatus" in doc["app"]:
            return "yarn"
        if "events" in doc and isinstance(doc["events"], list) and doc["events"] and "cluster_id" in doc["events"][0]:
            return "databricks"
        if "Cluster" in doc and isinstance(doc["Cluster"], dict):
            return "emr"
        if "clusterName" in doc and ("statusHistory" in doc or "status" in doc):
            return "dataproc"
    return "generic"


def _camel(d: Any) -> Any:  # pragma: no cover - only used with the live client
    if isinstance(d, dict):
        out = {}
        for k, v in d.items():
            parts = str(k).split("_")
            out[parts[0] + "".join(p.title() for p in parts[1:])] = _camel(v)
        return out
    if isinstance(d, list):
        return [_camel(x) for x in d]
    if hasattr(d, "isoformat"):
        return d.isoformat()
    return d

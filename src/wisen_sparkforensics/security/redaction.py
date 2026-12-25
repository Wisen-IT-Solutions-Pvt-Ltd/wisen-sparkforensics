"""Redaction of credentials, sensitive configuration values, SQL literals and personal data.

Applied when evidence is collected, so secrets never reach the evidence store, reports, bundles,
the knowledge base, notifications or AI providers. Redaction is pattern based and can miss
secrets with unusual names or formats: treat forensic output from sensitive systems as
confidential anyway.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

REDACTED = "*********(redacted)"

# Same spirit as Spark's own spark.redaction.regex default "(?i)secret|password|token|access[.]?key",
# extended with common cloud and JDBC credential names.
DEFAULT_SENSITIVE_KEY_PATTERN = (
    r"(?i)(secret|password|passwd|pwd|token|credential|access[._-]?key|secret[._-]?key|private[._-]?key|"
    r"api[._-]?key|auth(?!or)|sas[._-]?token|signature|keystore|truststore|jaas|session[._-]?key|"
    r"connection[._-]?string|sasl|oauth|client[._-]?secret|account[._-]?key)"
)

_VALUE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("url-credentials", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^:/@\s]+):([^@/\s]+)@")),
    ("azure-sas", re.compile(r"(?i)\bsig=[A-Za-z0-9%+/=]{16,}")),
    ("key-value-secret", re.compile(r"(?i)\b(password|passwd|pwd|secret|token|apikey|api_key)=([^;&\s,]+)")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("ai-api-key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
]

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_CARD = re.compile(r"(?<![\w-])[3-6]\d{3}(?:[ -]?\d){11,12}(?![\w-])")
_PHONE = re.compile(r"(?<![\w.])\+?\d{1,3}[ -]?\(?\d{2,4}\)?[ -]\d{3,4}[ -]\d{3,4}(?![\w.])")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PATH = re.compile(
    r"(?i)\b(?:file|hdfs|s3a?|s3n|gs|abfss?|wasbs?|adl|dbfs|oss|viewfs)://[^\s,\]\)\"']+"
    r"|(?<![\w/])/(?:home|Users|user|data|mnt|tmp|var|opt|dbfs|Volumes|Workspace)/[^\s,\]\)\"']+"
    r"|\b[A-Za-z]:[\\/][^\s,\]\)\"']+"
)
_SQL_STRING = re.compile(r"'(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.)*\"")
_SQL_NUMBER = re.compile(r"(?<![\w#.$])-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?[LDSYBF]?(?![\w#])")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


@dataclass
class Redactor:
    """Configurable redaction policy."""

    enabled: bool = True
    key_pattern: str = DEFAULT_SENSITIVE_KEY_PATTERN
    extra_key_patterns: list[str] = field(default_factory=list)
    extra_value_patterns: list[str] = field(default_factory=list)
    redact_paths: bool = False
    redact_hosts: bool = False
    redact_emails: bool = True
    redact_pii: bool = True
    redact_sql_literals: bool = True
    _key_re: re.Pattern[str] = field(init=False, repr=False)
    _extra_values: list[re.Pattern[str]] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        patterns = [p[4:] if p.startswith("(?i)") else p for p in (self.key_pattern, *self.extra_key_patterns)]
        self._key_re = re.compile("|".join(f"(?:{p})" for p in patterns), re.IGNORECASE)
        self._extra_values = [re.compile(p) for p in self.extra_value_patterns]

    @classmethod
    def from_settings(cls, settings: Any) -> Redactor:
        return cls(
            enabled=settings.enabled,
            extra_key_patterns=list(settings.extra_key_patterns),
            extra_value_patterns=list(settings.extra_value_patterns),
            redact_paths=settings.redact_paths,
            redact_hosts=settings.redact_hosts,
            redact_emails=settings.redact_emails,
            redact_pii=settings.redact_pii,
            redact_sql_literals=settings.redact_sql_literals,
        )

    # ------------------------------------------------------------------ configuration
    def is_sensitive_key(self, key: str) -> bool:
        return bool(self._key_re.search(key))

    def redact_value(self, key: str, value: str | None) -> str | None:
        if value is None or not self.enabled:
            return value
        if self.is_sensitive_key(key):
            return REDACTED
        return self.redact_text(value)

    def redact_config(self, conf: Mapping[str, str]) -> dict[str, str]:
        return {k: (self.redact_value(k, v) or "") for k, v in conf.items()}

    # ------------------------------------------------------------------ free text
    def redact_text(self, text: str) -> str:
        if not self.enabled or not text:
            return text
        out = text
        for name, pattern in _VALUE_PATTERNS:
            if name == "url-credentials":
                out = pattern.sub(lambda m: f"{m.group(1)}{REDACTED}@", out)
            elif name == "key-value-secret":
                out = pattern.sub(lambda m: f"{m.group(1)}={REDACTED}", out)
            else:
                out = pattern.sub(REDACTED, out)
        for pattern in self._extra_values:
            out = pattern.sub(REDACTED, out)
        if self.redact_emails:
            out = _EMAIL.sub("<email>", out)
        if self.redact_pii:
            out = _SSN.sub("<id-number>", out)
            out = _CARD.sub(lambda m: "<card-number>" if self._is_card(m.group(0)) else m.group(0), out)
            out = _PHONE.sub("<phone>", out)
        if self.redact_hosts:
            out = _IPV4.sub("<ip>", out)
        if self.redact_paths:
            out = _PATH.sub("<path>", out)
        return out

    @staticmethod
    def _is_card(candidate: str) -> bool:
        digits = re.sub(r"\D", "", candidate)
        return 15 <= len(digits) <= 16 and _luhn_ok(digits) and len(set(digits)) > 2

    def redact_sql(self, sql: str) -> str:
        """Mask SQL string and numeric literals (when enabled), then apply text redaction."""
        if not self.enabled:
            return sql
        out = redact_sql_literals(sql) if self.redact_sql_literals else sql
        return self.redact_text(out)

    def redact_any(self, value: Any, key: str = "") -> Any:
        """Recursively redact a JSON-like structure (mapping keys decide sensitivity)."""
        if not self.enabled:
            return value
        if isinstance(value, Mapping):
            return {k: self.redact_any(v, str(k)) for k, v in value.items()}
        if isinstance(value, list | tuple):
            return [self.redact_any(v, key) for v in value]
        if isinstance(value, str):
            return REDACTED if key and self.is_sensitive_key(key) else self.redact_text(value)
        return value


DEFAULT_REDACTOR = Redactor()
NO_REDACTION = Redactor(enabled=False)


def redact_text(text: str, redactor: Redactor | None = None) -> str:
    return (redactor or DEFAULT_REDACTOR).redact_text(text)


def redact_config(conf: Mapping[str, str], redactor: Redactor | None = None) -> dict[str, str]:
    return (redactor or DEFAULT_REDACTOR).redact_config(conf)


def redact_sql_literals(sql: str) -> str:
    """Replace quoted strings and numeric literals with ``?``.

    Identifiers that contain digits (``col1``, ``t2.k#12L``) are kept. This is a lexical pass,
    not a SQL parser, so literals inside unusual constructs may be missed or over-masked.
    """
    out = _SQL_STRING.sub("?", sql)
    return _SQL_NUMBER.sub("?", out)

"""Redaction: secrets, tokens, credentials in URLs, emails and SQL literals are masked before storage."""

from wisen_sparkforensics.config import RedactionSettings
from wisen_sparkforensics.security.redaction import Redactor

text = (
    "spark.hadoop.fs.s3a.secret.key=AKIAEXAMPLE123 jdbc:postgresql://etl:hunter2@db:5432/sales "
    "Authorization: Bearer eyJhbGciOi.example.sig owner=ops@example.com "
    "SELECT * FROM orders WHERE card = '4111111111111111'"
)
print(Redactor.from_settings(RedactionSettings()).redact_text(text))

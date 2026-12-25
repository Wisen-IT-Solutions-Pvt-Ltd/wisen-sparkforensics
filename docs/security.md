# Security and privacy

## Threat model

Inputs come from systems that may be compromised, or that are simply full of other people's
data. An event log, a log file, an export or a bundle may contain:

- secrets;
- personal data;
- text crafted to look like instructions;
- archives built to exhaust disk or memory.

The tool treats every input as **untrusted data**.

| Risk | Control |
|---|---|
| Code execution from evidence | Nothing found in evidence is executed or evaluated: no `eval`, no SQL execution, no shell |
| Unsafe deserialization | Pickle is never used. JSON is parsed with size limits. YAML uses the safe loader with alias-expansion and duplicate-key checks |
| Archive attacks | Bundle members are checked for absolute paths, `..`, symlinks, member count, total size and compression ratio before anything is read |
| Decompression bombs | gzip output is bounded per step. Line, document and total sizes are capped (`limits.*`) |
| HTML injection in reports | Jinja2 autoescaping, no inline scripts, a strict Content Security Policy, and no external requests |
| CSV formula injection | Cells starting with `=`, `+`, `-`, `@`, tab or CR are prefixed |
| Prompt injection (AI) | Evidence is fenced as untrusted, closing tags are stripped, injection-like text is flagged, the output is schema-validated, and AI notes are never treated as evidence |
| Dashboard exposure | Binds to 127.0.0.1. Remote binding needs `allow_remote` and a 16+ character bearer token compared in constant time |
| Secrets in outputs | Redaction when evidence is collected, plus a stricter pass for bundles and AI requests |

## Redaction

On by default (`redaction.enabled`).

- **Always masked:**
    - values of configuration keys that look sensitive (password, secret, token, credential,
      access and secret keys, SAS, keystore, JAAS, OAuth, connection strings and others; the
      pattern extends Spark's own `spark.redaction.regex`);
    - credentials in URLs;
    - AWS access keys, JWTs, bearer tokens, private keys, GitHub, Slack, Google and AI API keys.
- **Masked by default:** emails, card numbers (Luhn-checked), phone numbers, national-id-like
  numbers, SQL string and number literals.
- **Optional:** IPv4 addresses (`redact_hosts`), storage URIs and absolute data paths
  (`redact_paths`).
- **Your own patterns:** `extra_key_patterns`, `extra_value_patterns`.

Redaction is pattern based and can miss a secret with an unusual name or format. Treat incident
files from sensitive systems as confidential anyway.

## What leaves the machine

Nothing, unless you configure it:

- **Notifications** (webhook, Slack, Teams, email) send a summary: ids, severity, category, the
  top hypothesis and impact. They never send evidence or configuration values. Only HTTPS
  webhooks are accepted.
- **The AI assistant** sends redacted, bounded evidence to the provider you configure, only when
  `ai.enabled` is true and the call passes `authorized=True`.
- **Live mode** sends GET requests to the Spark UI or History Server you point it at.

There is no telemetry.

## What the tool never does

It never:

- restarts, cancels or reconfigures applications;
- modifies streaming checkpoints;
- deletes data;
- collects heap dumps;
- writes to Spark storage.

The knowledge base deletes only what you ask it to (`apply_retention`, `delete`).

## Plugins

Plugins are ordinary Python packages that run with your permissions. They are **not sandboxed**.
They load only when `load_plugins` is true or you call `PluginManager().load()`.

## Reporting a vulnerability

See [SECURITY.md](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-sparkforensics/blob/main/SECURITY.md).
Please report privately; do not open a public issue.

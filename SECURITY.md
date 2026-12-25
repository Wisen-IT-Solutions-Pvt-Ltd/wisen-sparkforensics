# Security policy

## Supported versions

Security fixes are made for the latest released version.

## Reporting a vulnerability

Please do **not** open a public issue. Email **info@wisenitsolutions.com** with:

- a description of the problem and its impact;
- steps or an input that reproduces it, redacted;
- the wisen-sparkforensics, Python and Spark versions.

We aim to acknowledge reports within three working days, and to agree a fix and disclosure
timeline with you. We credit reporters who wish to be credited.

## Scope

Of particular interest:

- secrets or personal data that survive redaction into evidence, reports, bundles, the knowledge
  base, the dashboard, notifications or AI requests;
- any input that can cause any of the following: an event log, log file, platform export,
  bundle, policy, signature file or progress file;
    - code execution;
    - deserialization of objects;
    - file writes outside the requested output;
    - unbounded memory, disk or time use;
- path traversal, symlink or decompression-bomb bypasses in bundle handling;
- dashboard authentication, Content Security Policy or HTML-escaping bypasses;
- prompt-injection paths that make AI output be treated as evidence or acted on.

## Out of scope by design

- **Plugins** are ordinary Python packages that run with your permissions. They are **not
  sandboxed**. A malicious plugin is equivalent to a malicious dependency. Plugins load only when
  `load_plugins` is enabled or `PluginManager().load()` is called.
- **Integrity hashes** in bundles detect changes after a bundle was written. They do not
  authenticate who wrote it. A bundle from an untrusted party is untrusted input. It is safe to
  open, but its content is not trustworthy.
- **Redaction** is pattern based. A secret with an unrecognised name or format can survive. That
  is worth reporting so the patterns can improve, but it is not a guarantee the tool makes.

The design is described in the
[security documentation](https://wisen-it-solutions-pvt-ltd.github.io/wisen-sparkforensics/security/).

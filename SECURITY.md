# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's **Report a vulnerability** feature in the repository's Security tab, if enabled.

Do not open a public issue or include proxy URIs, UUIDs, passwords, subscription URLs, access tokens, or other credentials in a report.

Include:
- A concise description of the issue and its potential impact.
- Reproduction steps using synthetic test data.
- The affected commit, workflow, or file path.
- Any suggested mitigation.

Please allow maintainers reasonable time to investigate and prepare a fix before public disclosure.

## Known residual risks

- **DNS rebinding window (source fetching).** Source hosts are pre-checked
  to resolve only to public addresses, but the HTTP client re-resolves the
  hostname when it connects, so a hostile DNS operator could theoretically
  return a public address for the check and a non-public one for the
  connection (a time-of-check/time-of-use gap). TLS certificate validation
  still applies to the connection, and source content is treated as
  untrusted data throughout the pipeline; the gap is accepted and recorded
  here rather than only in code comments.

## Credential exposure

Treat any credential or proxy URI that has appeared in this public repository, its history, workflow logs, artifacts, or public discussions as compromised. Revoke or rotate it at the provider. Removing a file from the current branch does not remove historical copies, forks, caches, or existing clones.

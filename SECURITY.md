# Security Policy

## Supported Versions

Security fixes are applied to the latest release of `dnsblog`. Only the most recent minor release line receives security updates.

| Version | Supported |
| ------- | --------- |
| latest release | Yes |
| older releases | No |

## Reporting a Vulnerability

**Please do not open public issues for security vulnerabilities.**

Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/drawmeanelephant/dnsblog/security/advisories/new) for this repository. You should receive an acknowledgement within a few days. If the issue is confirmed, a fix will be developed and released before public disclosure, with credit to the reporter unless you prefer otherwise.

## Security Model Notes

`dnsblog` treats all DNS responses as untrusted input and enforces size limits, query budgets, timeouts, decompression-bomb guards, and terminal escape sanitization. When assessing whether something is a vulnerability, please keep the documented trust model in mind:

- **SHA-256** verifies content integrity of reassembled chunks; it does not authenticate publishers on its own.
- **Ed25519 signatures** authenticate publishers when readers pin or verify the blog's public key (`pk` / `pk_prev`).
- **DNSSEC `AD` bit** reporting depends on the validating resolver and the path to it; it is informational and independent of end-to-end signatures.
- Plaintext DNS queries are visible to resolvers and network observers. `dnsblog` does not provide reader anonymity.

Issues that violate these documented boundaries — for example, a way to forge a valid Ed25519 signature, bypass SHA-256 verification, escape size/budget limits, or smuggle terminal control sequences into rendered output — are in scope. Attacks that require already-documented trust assumptions (a malicious recursive resolver forging unsigned posts, DNS traffic observation) are considered known limitations, though hardening ideas are always welcome.

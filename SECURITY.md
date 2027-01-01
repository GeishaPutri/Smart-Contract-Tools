# Security Policy

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability in SolGuard. Use GitHub's private vulnerability reporting feature for this repository if available, or contact the repository maintainers through the security contact listed in the repository profile.

Include:

- affected version and operating system
- minimal reproduction steps
- proof of impact
- suggested remediation, if available

Please allow maintainers to investigate and coordinate disclosure before publishing details.

## Supported versions

Security fixes are released for the latest minor version. Use the newest released package and Python runtime.

## Repository hardening

Maintainers should enable:

- private vulnerability reporting
- required pull-request reviews
- required status checks
- CodeQL and test workflows
- signed or verified commits
- two-factor authentication for maintainers
- secret scanning and push protection
- Dependabot security updates
- branch protection for `main`/`master`

SolGuard does not execute Solidity files or project build scripts. `scan-github` only uses Git to make a shallow HTTPS clone and scans source text locally.

# Security Policy

## Supported versions

NoskScan is pre-1.0. Security fixes are applied to the latest `main` branch and
the most recent release. Older tags may not receive fixes.

## Reporting a vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report privately using GitHub's
[private vulnerability reporting](https://github.com/DexopT/NoskScan/security/advisories/new)
or email the maintainers through the contact listed on the repository profile.
Please include:

- A description of the issue and its impact
- Steps to reproduce (minimal proof of concept if possible)
- Affected version/commit, platform, and build features
- Any suggested mitigation

You can expect an initial acknowledgement within a few days. Please allow a
reasonable disclosure window before publishing details; coordinated disclosure is
appreciated.

## Scope

In scope:

- Memory-safety issues in the `unsafe` packet/socket code
- Incorrect capability checks (for example, unprivileged code reaching a raw
  backend)
- Pack signature or digest verification bypasses
- Remote or local denial-of-service reachable from scanned input
- Command/argument injection through scanner input
- Supply-chain risks in the build or release pipeline

Out of scope:

- Scanning hosts you do not own or have permission to test (see the README's
  legal notice — that is a usage policy, not a vulnerability)
- Reports about missing features already documented in
  [`docs/roadmap.md`](docs/roadmap.md)
- Vulnerabilities in third-party dependencies that are already public and
  tracked upstream (please still report them if NoskScan makes exploitation
  easier)

## Safe harbour

We will not pursue legal action against researchers who make a good-faith effort
to follow this policy, act only against their own systems, and avoid privacy
violations and service disruption while investigating.

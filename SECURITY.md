# Security policy

## Supported versions

Security fixes target the `main` branch (`0.1.x`).

## Reporting a vulnerability

Do not open a public GitHub issue for an unpatched security bypass or vulnerability. Report findings privately using one of two channels.

1. Open a private Security Advisory on the Jiminee GitHub repository.
2. Contact Josh Cruz through the address listed on his GitHub profile (`Josh-Cruz`).

Include steps to reproduce, the rule or boundary bypassed, and expected versus observed verdicts. Expect an acknowledgment within 72 hours.

## In scope

- Bypasses of the deterministic reference monitor (`core/`, `checks/`, `policy/`).
- Normalization and Unicode confusable evasions (variation selectors, tag characters, bidirectional overrides, homoglyphs).
- Escapes around provenance tainting, honeytoken detection, sensitization lockouts, or dossier aggregation thresholds.
- Tampering with signed policy bundles or hash-chained audit logs without detection.
- Coverage gaps where a tool on a wrapped agent executes without passing Jiminee pre-tool and post-tool guardrails.

## Out of scope

These boundaries match Section 8 of [docs/PRD.md](docs/PRD.md).

- Host OS compromise or arbitrary local code execution before Jiminee initializes.
- Compromised model weights or an adversarial model provider.
- Covert timing channels outside monitored tool arguments and outputs.
- Out-of-band side effects from tools outside Jiminee's registered adapter surface.
- A human operator choosing to approve a spoofed or risky action after reading the approval prompt.

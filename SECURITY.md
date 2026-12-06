# Security policy

AuthShield is an educational, local-first API security lab. It is not a production-certified security product. The intentionally vulnerable demonstrations must remain disabled outside an isolated local exercise.

## Supported versions

Security fixes are intended for the latest released version. Before the first public release, use the current repository state and check the release notes for supported tags.

## Reporting a vulnerability

Please do not publish exploit details, credentials, personal information, or sensitive scan evidence in a public issue.

If GitHub private vulnerability reporting is enabled for the repository, use the repository's **Security → Report a vulnerability** workflow. Otherwise, contact the maintainers through the contact method listed on the repository profile and request a private disclosure channel. There is no dedicated security email or bug bounty configured at this time.

Include the affected version or commit, the component and configuration, security impact, and a minimal reproduction using only an AuthShield instance or another system for which you have explicit authorization. Redact tokens and personal data. Do not include destructive payloads or access data belonging to other people.

The maintainers will acknowledge a report when practicable, investigate and coordinate a fix, and agree on public disclosure timing with the reporter. This project does not authorize testing third-party systems.

## Safe use

- Keep the scanner loopback-only and use it only against systems you own or are explicitly authorized to test.
- Never enable vulnerable labs on a network-exposed or production deployment.
- Use synthetic accounts and data; do not put real credentials or sensitive data into reports or screenshots.
- Report suspected scanner-safety bypasses privately before sharing technical details.

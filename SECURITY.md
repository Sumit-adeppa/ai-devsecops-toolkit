# Security Policy

## Supported use
This repository provides defensive security automation for repositories and systems you own or are explicitly authorized to assess. Do not use these workflows against third-party systems without written permission.

## Reporting a vulnerability
Do not open a public issue for a suspected vulnerability. Use GitHub's private vulnerability reporting feature if it is enabled for this repository, or contact the repository owner through a private channel. Include:
- A concise description and impact.
- A minimal, non-destructive reproduction.
- Affected versions or commit.
- Suggested mitigation, if known.

Do not include live credentials, personal data, or weaponized proof-of-concept payloads in reports.

## Secrets
Never commit credentials, private keys, tokens, production data, or scanner reports containing sensitive information. Rotate any credential that may have been exposed.

## Security testing boundaries
- DAST is disabled by default and is limited to targets explicitly listed in `.security/allowed-targets.txt`.
- The default ZAP workflow uses a passive baseline scan.
- Active scans require a separate, documented authorization and must not be enabled against production by default.
- Keep rate limits conservative and stop testing if service stability is affected.

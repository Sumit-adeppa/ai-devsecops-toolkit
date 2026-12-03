# AI DevSecOps Toolkit

A security automation toolkit for GitHub repositories, combining CI quality gates, static and dependency analysis, secret detection, infrastructure and container scanning, authorized dynamic testing, and local-model-assisted code review.

## Project status

Repository bootstrap only. The implementation is developed on a dedicated feature branch and submitted through pull requests. Do not commit implementation changes directly to `main`.

## Security principles

- Run penetration-testing tools only against systems you own or are explicitly authorized to test.
- Default dynamic testing targets to local or dedicated staging environments.
- Keep credentials out of source control and use least-privilege workflow permissions.
- Pin third-party GitHub Actions to verified full commit SHAs.
- Treat AI findings and proposed fixes as untrusted until reviewed and tested by a human.
- Prefer local AI inference; do not require paid model APIs.

## Planned capabilities

SAST, secret scanning, dependency and SBOM analysis, container and IaC scanning, GitHub Actions security checks, DAST, API security testing, and local AI-assisted pull-request review.

## License

License selection is pending. Do not assume this project is licensed for redistribution until a license is added.

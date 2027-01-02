# Governance

This document describes how `attest` is owned, how decisions are made, and how scope is protected as the project grows.

## Project Ownership

`attest` is hosted under the [Mad-Deecent](https://github.com/Mad-Deecent) GitHub organization (`https://github.com/Mad-Deecent/attest`) and licensed under the [MIT License](LICENSE).

Today the repository has one active lead maintainer (see [MAINTAINERS.md](MAINTAINERS.md)). To reduce bus-factor risk over time, the goal is to expand write, review, and repository-admin access to at least two active maintainers as regular contributors step up.

## Roles and Permissions

| Role | Responsibilities | Repository permissions |
| --- | --- | --- |
| **Contributor** | Reports bugs, discusses ideas, submits PRs and docs | Public read, issues, fork-and-PR |
| **Maintainer** | Triages issues, reviews and merges PRs, handles releases and security advisories, enforces the Code of Conduct | Write access (merge PRs, manage labels, publish releases) |
| **Organization Owner** | Manages GitHub organization settings, branch protection, secrets, and maintainer roster | Admin access |

## How Decisions Are Made

- **Small changes (docs, tests, straightforward bug fixes):** Any maintainer can approve and merge once required CI checks pass.
- **Features, connectors, and UX changes:** Start with a public GitHub issue to confirm alignment with the project's scope and design boundaries. Maintainers decide by lazy consensus; if disagreement remains, active maintainers vote publicly in the issue.
- **Breaking changes (API contracts, persistence schema, policy semantics, or privacy boundary):** Require a public issue and a short Architecture Decision Record in [`docs/adr/`](docs/adr/) before merging.
- **Governance changes:** Require consensus from all active maintainers via pull request.

## Scope and Saying No

The project's Vision and Scope lives in [`README.md`](README.md#vision-and-scope). When declining an issue or pull request that falls outside scope, conflicts with the privacy boundary, or adds maintenance burden we cannot sustain, maintainers will say no kindly and write down the reason publicly in the issue or PR.

## Public Communication

All substantive technical decisions, trade-offs, and roadmap updates belong in public GitHub issues, pull requests, and [`docs/adr/`](docs/adr/) so anyone can follow the reasoning without needing access to private chat channels. Security reports are the one exception and follow [SECURITY.md](SECURITY.md).

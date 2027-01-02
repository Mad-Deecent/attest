# Maintainers

This file lists who maintains `attest`, what maintainers handle, expected response times, and how new maintainers join.

## Current Maintainers

| Name | GitHub | Focus |
| --- | --- | --- |
| Brandon Williams | [@btdeviant](https://github.com/btdeviant) | Project lead, architecture, releases, security advisories |

## Responsibilities

Maintainers are responsible for:

1. Triaging issues and reviewing pull requests against correctness, security, and privacy invariants.
2. Keeping CI checks, container builds, and the Helm chart healthy.
3. Maintaining clear domain language across [`GLOSSARY.md`](GLOSSARY.md) and [`docs/adr/`](docs/adr/).
4. Shepherding breaking changes through public discussion before merge.
5. Responding privately to security reports per [SECURITY.md](SECURITY.md).
6. Upholding the [Code of Conduct](CODE_OF_CONDUCT.md).

## Support SLAs and Release Cadence

`attest` is maintained on a best-effort volunteer basis. Responses may take longer during busy periods, and these timelines are targets:

- **Security reports:** Acknowledge within 48 hours.
- **Issues:** Respond within 1 week.
- **Maintainer pull requests:** Review within 3 days.
- **Community pull requests:** Review within 1 to 2 weeks.

Release cadence:

- **Security and critical bug fixes:** ASAP as needed.
- **Minor releases:** Cut when meaningful changes accumulate on `main`.
- **CI artifacts:** Container images (`ghcr.io/mad-deecent/attest`, `attest-voice`, `attest-face`) and the OCI Helm chart (`oci://ghcr.io/mad-deecent/charts/attest`) build and publish from `main`.

## How to Become a Maintainer

We welcome additional maintainers to keep the project sustainable and reduce single-maintainer risk. Contributors are typically invited when they:

- Participate constructively for roughly 3 or more months (code, reviews, documentation, or issue triage).
- Demonstrate sound judgment on `attest`'s privacy boundaries, fail-closed defaults, and scope.
- Receive consensus approval from current active maintainers (see [GOVERNANCE.md](GOVERNANCE.md)).

## Stepping Down

Maintainers may step down or move to emeritus status at any time by opening a pull request to update this file. Past contributions stay credited here gratefully.

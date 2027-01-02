# Contributing to attest

Thanks for helping improve `attest`. Whether you are fixing a typo, reporting a bug, adding a producer or connector, or sharpening calibration docs, your help is welcome.

Please read the [Code of Conduct](CODE_OF_CONDUCT.md) before participating. For background on how the project fits together and how decisions are made, see [`GLOSSARY.md`](GLOSSARY.md), [`docs/design/v0.md`](docs/design/v0.md), [`docs/adr/`](docs/adr/), and [GOVERNANCE.md](GOVERNANCE.md).

## Ways to contribute

- **Bug reports and questions:** Open an issue using the [bug report template](.github/ISSUE_TEMPLATE/bug_report.md) (for security vulnerabilities, follow [SECURITY.md](SECURITY.md) privately).
- **Documentation and glossary clarity:** Fix rough edges, outdated flags, or confusing examples.
- **Tests and calibration notes:** Expand coverage, add reproducible calibration tooling, or document real-world edge cases.
- **Connectors and producers:** Build external producers or integration connectors behind the narrow interfaces documented in `docs/adr/`.
- **Starter issues:** Browse [`good first issue` and `help wanted` issues](https://github.com/Mad-Deecent/attest/contribute) for approachable work.

## Before writing code

- **Small changes (docs, tests, straightforward bug fixes):** Go ahead and open a pull request directly.
- **New features, connectors, or breaking changes:** Open a [GitHub Issue](https://github.com/Mad-Deecent/attest/issues/new/choose) first so we can check scope against the Vision and Scope section in [`README.md`](README.md), [`GLOSSARY.md`](GLOSSARY.md), and existing ADRs before you spend time building.

## Local development setup

### Prerequisites

- **Core server and `attest-gateway`:** Go `1.25+`
- **Reference producers (optional):** Python `3.12+` and [`uv`](https://docs.astral.sh/uv/)
- **Helm chart checks (optional):** Helm 3
- **Real-browser E2E tests (optional):** Docker and Node `22+`

### First-time setup and checks

Clone the repository and run the same checks CI executes on every pull request:

```bash
git clone https://github.com/Mad-Deecent/attest.git
cd attest

# Core Go server and attest-gateway
go build ./...
go vet ./...
go test -count=1 -race ./...

# Voice producer unit tests (no model downloads needed)
cd producers/voice && uv sync && uv run pytest -q && cd ../..

# Face producer unit tests (no model downloads needed)
cd producers/face && uv sync && uv run pytest -q && cd ../..

# Helm chart lint
helm lint charts/attest
```

To run `attest` locally with static development tokens:

```bash
go run ./cmd/attest -config attest.example.json
```

To run the real-browser Playwright UAT (spins up live Ory Hydra/Kratos containers and a mock UniFi Protect server):

```bash
npm --prefix e2e ci
npx --prefix e2e playwright install --with-deps chromium
./e2e/run-bundled-ory-uat.sh
```

### Common setup issues

- **Producer tests fail looking for models:** Unit tests in `producers/voice` and `producers/face` use fakes and need no model weights. Only live inference and `demo/car/run.sh` require `producers/voice/scripts/download-models.sh` (and `fetch-librispeech.sh` for the default demo audio).
- **Playwright UAT fails immediately:** Confirm Docker is running and your user can launch containers before running `./e2e/run-bundled-ory-uat.sh`.
- **Port `:8420` already in use:** Pass `-listen 127.0.0.1:18420` to `go run ./cmd/attest`.

## Coding and architectural standards

- **Go:** Format with `gofmt`, keep `go vet ./...` clean, and add tests that pass with `go test -count=1 -race ./...`.
- **Python producers:** Manage dependencies with `uv`, test with `pytest`, keep runtime CPU-only, and stick to commercially permissive dependencies and model weights (MIT, Apache-2.0, or equivalent).
- **Embedded web UIs (`internal/server/console/`, `internal/server/enroll/`, `internal/server/auth/`):** Use embedded vanilla ES modules and CSS under the strict Content Security Policy (no inline scripts/styles, no external CDN assets). `go build ./...` remains the complete build pipeline (see [ADR-0001](docs/adr/0001-presentation-v3-zero-build-instrument.md)).
- **Privacy boundary:** Raw audio, images, video, and biometric templates stay strictly inside external producers. `attest` receives only identity UUIDs, enrollment timestamps, and calibrated LLRs, and never writes plaintext integration credentials into `attest.json`.
- **Naming and spelling:** Use American spelling (`enroll`, `recognized`, `behavior`) and match the terms defined in [`GLOSSARY.md`](GLOSSARY.md).
- **Architecture Decision Records:** When introducing a significant interface boundary, security model change, or breaking contract change, add a short ADR under [`docs/adr/`](docs/adr/).

## Commit messages and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/) matching repository history (for example: `feat(face): ...`, `fix(setup): ...`, `docs: ...`, `chore: ...`).
- Keep pull requests focused on one change with tests covering new or fixed behavior.
- Complete the pull request template (`.github/PULL_REQUEST_TEMPLATE.md`) honestly, including noting any checks you could not run locally.
- Update `README.md`, `GLOSSARY.md`, or relevant sub-package docs whenever behavior or flags change.

## Review process and expectations

Current maintainers are listed in [MAINTAINERS.md](MAINTAINERS.md). Reviews happen publicly in pull requests and focus on correctness, privacy and security boundaries, clarity, and keeping complexity small.

This project is maintained on a best-effort volunteer basis. We aim to respond to community pull requests within 1 to 2 weeks and issues within 1 week; see [MAINTAINERS.md](MAINTAINERS.md) for full SLA details.

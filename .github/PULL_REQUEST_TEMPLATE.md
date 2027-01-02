## What does this do?
Summarize the change clearly.

## Why?
Explain the motivation and link any related issue (for example `Closes #123`).

## Testing
Check what you ran locally (and note anything you could not run):

- [ ] `go build ./...` and `go vet ./...`
- [ ] `go test -count=1 -race ./...`
- [ ] `cd producers/voice && uv run pytest -q` (if touching `producers/voice`)
- [ ] `cd producers/face && uv run pytest -q` (if touching `producers/face`)
- [ ] `helm lint charts/attest` (if touching `charts/attest`)
- [ ] `./e2e/run-bundled-ory-uat.sh` (if touching auth, setup, or console UI flows)

## Checklist
- [ ] Focused diff with tests covering behavior changes
- [ ] Privacy boundary preserved (no biometrics, raw media, or plaintext integration secrets in `attest` core)
- [ ] Strict CSP and zero-build UI preserved (if touching `internal/server/console/`, `enroll/`, or `auth/`)
- [ ] American spelling and `GLOSSARY.md` terms followed
- [ ] Docs and/or `docs/adr/` updated if behavior, flags, or contracts changed

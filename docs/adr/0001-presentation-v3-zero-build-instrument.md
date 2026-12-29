# Zero-build embedded precision-instrument presentation layer

We serve Sign-In (`/`), the User Portal (`/enroll`), and the Admin Console (`/console/`) as embedded vanilla ES modules, templates, and CSS via `go:embed` with a strict CSP and zero external assets or JS build step. The v3 presentation layer adopts a dark-first precision-instrument aesthetic (with full light parity), surfaces technical telemetry (`floor` / `presumed` / `confident` / `corroborated`, LLRs, posteriors, TTLs, OIDC `sub`), replaces horizontal Policy role-matrix columns with a scalable table and dedicated RBAC + FGA Permission Rule Editor page, and highlights `ambiguous`, `unknown`, and low-confidence Presence tracks with warning marks and amber hairlines.

## Considered Options

- **SPA toolchain (Vite + TypeScript + React/Svelte)** — richer component tooling, rejected because it breaks `attest`'s single-binary `go build` property, introduces npm maintenance burden, and adds bundle/CSP complexity for a console designed to stay lightweight and self-contained.
- **Horizontal Policy role matrix** — worked for 3 smart-home roles, rejected because real IT/security organizations have dozens of IdP groups and FGA relations that quickly turn column matrices unreadable.
- **Muted styling for unresolved Presence tracks** — v2 greyed out `ambiguous` and `unknown` rows; dropped because operators need low-confidence and unrecognized subjects visually prioritized rather than hidden.

## Consequences

- `go build ./...` remains the complete build pipeline across all surfaces.
- Every UI change respects strict CSP (no inline scripts/styles or CDN fonts in production assets) and mirrors the reference prototype at `docs/design/presentation-v3/index.html`.

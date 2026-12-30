# Bundled Ory sidecars and native `/auth` sign-in UI

`attest` supports two deployment modes behind the exact same identity-provider contract: **Bring-Your-Own IdP** (glue-only integration with an existing Keycloak, Ory, or generic OIDC stack) and **Bundled Ory Sidecar Mode** (`ory.bundled.enabled=true` in `charts/attest/`) for greenfield first-time installs that do not yet run a cIAM or FGA system. In both modes, `attest` can render Ory Hydra's login, consent, and logout screens under `/auth/*` while **never** receiving, storing, or hashing user passwords — login forms post directly to Kratos Public's self-service endpoint with a validated `form-action` CSP, and only Kratos session cookies (`ory_*`, `csrf_token*`) are ever forwarded to Kratos.

## Considered Options

- **Bundling Keycloak as a sidecar** — rejected because Keycloak carries a heavy JVM footprint (~500 MB–1 GB RAM) and its own separate admin console, making it poorly suited for a lightweight single-pod default.
- **Deploying separate Kratos/Hydra Deployments inside `charts/attest/`** — rejected as the default greenfield chart shape because separate Pods require a separate database (two Deployments cannot safely share an RWO SQLite PVC) and expose Admin APIs over cluster networking requiring extra Services and NetworkPolicies. Operators who prefer independent scaling can still run standalone Ory and point `attest` at it in Bring-Your-Own mode.
- **Shipping an extra community Ory admin dashboard container** — rejected because Ory's official self-hosted Console Lite is commercially licensed, and `attest` already owns the operator UI for people, roles/groups (`metadata_public.groups`), and policy.

## Consequences

- **Loopback admin boundary:** When `ory.bundled.enabled=true`, Hydra Admin (`127.0.0.1:4445`) and Kratos Admin (`127.0.0.1:4434`) bind strictly to pod loopback and are never exposed on the Kubernetes `Service` or `Ingress`.
- **Zero-dependency quickstart with a clean upgrade path:** Bundled mode defaults to SQLite on the existing single-writer RWO PVC (`openebs-hostpath` / cluster default) and also supports `storage.mode=postgres` with credentials supplied via `existingSecret`.
- **Zero password custody & non-editable RBAC groups:** Kratos self-service profile editing (`profile.enabled: false`) and open registration (`registration.enabled: false`) are disabled with `additionalProperties: false`, keeping authorization groups exclusively in admin-managed `metadata_public.groups`.
- **Transport-agnostic app layer:** The exact same `/auth/login`, `/auth/consent`, `/auth/logout`, and `/auth/error` handlers work whether Ory runs on `127.0.0.1` (bundled sidecars) or on separate Services in a dedicated namespace.

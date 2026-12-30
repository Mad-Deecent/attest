# cIAM directory interface: bundled Ory CRUD and read-only BYO hydration

Operators need to manage users, groups/roles, and agent grants directly in the console — both when running **bundled Ory** (which ships without its own admin dashboard) and when bringing an existing identity provider (**BYO** Keycloak or external Ory). To avoid vendor lock-in and prevent split-brain directory writes, directory access sits behind a narrow `DirectoryReader` / `DirectoryWriter` seam in `internal/provider/directory.go`.

## Considered Options

- **Calling Kratos and Keycloak REST APIs directly from console HTTP handlers** — rejected because it mixes wire details, pagination, and auth into server routes and makes read-only vs writable invariants harder to audit.
- **Enabling write-back to BYO Keycloak or external Ory** — rejected to preserve a single source of truth and least-privilege credentials. When an operator already runs Keycloak or external Ory, `attest` hydrates users, groups, and roles read-only and never modifies external accounts.
- **General-purpose OAuth2 client administration inside `attest`** — rejected because `attest`'s scope is limited to its own Users, Groups/Roles, Policies, and Grants/Delegations, not acting as a full cIAM for external applications.
- **Importing every role/group from a large BYO realm blindly** — rejected because unrelated realm roles pollute the `Policy` editor and blast-radius views. A categorized group/role picker modal with background auto-discovery (`+N new groups discovered`) mirrors the Protect device picker (ADR-0004).

## Consequences

- `DirectoryReader` (`Kind`, `Snapshot`) provides startup, periodic, and on-demand hydration for **bundled Ory**, **external Ory** (`kratosAdminUrl`), and **BYO Keycloak** (dedicated read-only `client_credentials` service client). Generic OIDC without an admin API continues falling back to enrollment-time hydration.
- `DirectoryWriter` embeds `DirectoryReader` and adds `CreateUser`, `UpdateUser`, `SetUserGroups`, `ResetPassword`, `RevokeSessions`, and `DeleteUser`. Write capability is strictly derived server-side (`isBundledOryActive`) — never accepted from client requests — and enforces a live last-admin lockout guard under `settingsMu`.
- In bundled Ory, roles/groups are stored exclusively in Kratos `metadata_public.groups` (never self-editable `traits`). Profile and group updates omit `credentials` on `PUT /admin/identities/{id}` so existing passwords are never wiped; only `ResetPassword` replaces the password credential.
- BYO Keycloak service-client secrets use `internal/secretbox` AES-256-GCM envelopes (`directory:keycloak:clientSecret` AAD) keyed by `ATTEST_SECRETS_KEY`, fail closed when the master key is unset, and are bound to their target (`keycloakBaseUrl`, `keycloakRealm`, `keycloakAdminRealm`, `clientId`). Switching identity providers clears stored directory config and cached snapshots.
- **Deferred follow-up:** Redesigning the first-run setup wizard into a guided step-by-step modal with friendly permission-model onboarding is intentionally sidelined for a future wave; this change adds concise inline guidance and README documentation only.

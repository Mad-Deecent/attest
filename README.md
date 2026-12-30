# attest
An evidence-driven identity assurance layer. Fuse signals, maintain identity beliefs, and map assurance bands into your existing authorization stack.

Status: early. The core runs in memory; see [docs/design/v0.md](docs/design/v0.md)
for the design and what is built.

## First run

```bash
go run ./cmd/attest
```

With no config file, attest starts unconfigured, keeps its state in
`~/.local/state/attest/attest.json` (`-data` to move it), and prints a one-time
setup code to its log. Open `http://localhost:8420/` and the console walks
through the rest: the code, the address people reach attest at, your identity
provider, finish. Then sign in with the account you connected with, which now
holds `attest-admin`, to manage connections and policy. Nothing needs a restart.

The console makes these calls, which also work from a script:

```bash
A=localhost:8420
# Trade the setup code for a 30-minute setup session; note the csrf it returns.
curl -c jar -X POST $A/v1/setup/session -d '{"code":"ABCD-EFGH-JKMN-PQRS"}'
CSRF=...
curl -b jar -H "X-CSRF-Token: $CSRF" -X PUT $A/v1/settings/public-url -d '{"publicUrl":"http://localhost:8420"}'
# Keycloak: an admin's username/password (or a realm-admin service client's
# clientId/clientSecret), used once and never stored.
curl -b jar -H "X-CSRF-Token: $CSRF" -X POST $A/v1/settings/provider -d '{
  "kind": "keycloak", "url": "https://idp.example.com", "realm": "home",
  "credential": {"username": "me", "password": "..."}}'
curl -b jar -H "X-CSRF-Token: $CSRF" -X POST $A/v1/setup/complete
```

Connecting Keycloak creates what is missing (realm roles `attest-admin`,
`attest-producer`, `attest-agent`, and a public enrollment client
`attest-enroll` that sends people back to `{publicUrl}/enroll/callback`), grants
you `attest-admin`, and reports what it created and what it found. For any
other OIDC provider, create a public client with PKCE yourself and connect
with `{"kind": "oidc", "issuer": "...", "clientId": "..."}`.

After setup the code is dead and settings take an `attest-admin` token:
`GET /v1/settings`, `PUT /v1/settings/public-url`, `PUT /v1/settings/policy`,
`POST /v1/settings/provider`. Changes apply at once, without a restart.
Locked out? Restart once with `-reset-setup` for a new code.

## Quickstart with a config file

For development and automation, a config file sets everything up front:

```bash
go run ./cmd/attest -config attest.example.json
```

```bash
A=localhost:8420
# Enroll an identity, give it a role, and let the agent act for it.
curl -X PUT $A/v1/identities/ana -H 'Authorization: Bearer dev-admin-token' -d '{"displayName":"Ana"}'
curl -X PUT $A/v1/identities/ana/roles -H 'Authorization: Bearer dev-admin-token' -d '{"roles":["resident"]}'
curl -X POST $A/v1/delegations -H 'Authorization: Bearer dev-admin-token' \
  -d '{"identityId":"ana","agent":"concierge","permissions":["*"],"grantedBy":"ana"}'

# A camera reports a face match as a log-likelihood ratio.
curl -X POST $A/v1/evidence -H 'Authorization: Bearer dev-face-token' -d '{
  "subject": {"key": "track-1", "zone": "lobby"}, "modality": "face",
  "observedAt": "'$(date -u +%FT%TZ)'", "expiresAt": "'$(date -u -d +5min +%FT%TZ)'",
  "candidates": [{"identityId": "ana", "llr": 6}], "calibration": "v1"}'

# The agent asks whether it may act for whoever track-1 is.
curl -X POST $A/v1/decisions -H 'Authorization: Bearer dev-agent-token' \
  -d '{"subject":"track-1","permission":"music.control"}'
```

`music.control` is granted. `door.unlock` is denied with `modalities 1 < min 2`
until a second, independent modality supports the same subject. A decision
request without a `subject` can only be granted floor permissions.

## Demo

[`demo/car/`](demo/car/) runs the whole path in one command: a voice producer
works out who said which words in a two-speaker recording, a scripted
assistant runtime turns trigger phrases into MCP tool calls, and
[`attest-gateway`](internal/gateway/README.md) asks attest before each call
reaches the MCP server. The owner's calendar request is served; the
passenger's email request is refused, with reasons.

```bash
demo/car/run.sh              # self-contained, static dev tokens
demo/car/run.sh --keycloak   # gateway and producer use OIDC client credentials
```

## Credentials from your identity provider

The quickstart uses static development tokens. To accept tokens from an OIDC
provider (Keycloak, Ory, Auth0, ...) instead, connect it as in
[First run](#first-run), or add its issuer to the config:

```json
"oidc": { "issuer": "https://idp.example.com/realms/home" }
```

A token opens the endpoints its roles allow: `attest-admin`, `attest-producer`,
`attest-agent`, read from `realm_access.roles`. Set `rolesClaim` and `roles` if
your provider names them differently, and `audience` to require one. An agent
is known to policy by the client the token was issued to.

## Managing Users, Groups & Roles

Open **Identities** in the console to view and organize people and groups across both **Users** and **Groups & Roles** tabs:

- **Bundled Ory (managed in `attest`):** Add users, edit profiles, assign/remove groups and roles (`metadata_public.groups`), reset passwords, revoke sessions, delete users, and create/delete custom policy groups right from the console. `attest` blocks removing, disabling, or deleting the last active `attest-admin`.
- **BYO Identity Providers (strictly read-only hydration):** `attest` syncs users, groups, and roles on startup, periodically, and on demand — it never writes back to your IdP.
  - **External Ory:** Reads identities and `metadata_public.groups` from your configured Kratos Admin URL.
  - **Keycloak:** Connect a dedicated **read-only** service client (`client_credentials`, stored encrypted via `ATTEST_SECRETS_KEY`).
  - **Generic OIDC (no admin API):** Falls back to hydrating users when they sign in at `/enroll`.

`attest` intentionally manages only its own users, groups/roles, policies, and agent grants — it does not act as a general-purpose OAuth2 client manager for unrelated apps.

### Quick Best-Practice Guide (BYO Keycloak)

1. **Create a dedicated read-only service client** (for example `attest-directory`) with **Client authentication ON**, **Service accounts roles ON**, and Standard/Direct flows OFF.
2. Under the client's **Service account roles**, assign only `realm-management` read roles: `view-users`, `view-realm`, and `query-groups`. Never grant write or `realm-admin` rights for directory sync.
3. **Keep your permission model simple:**
   - Use **`attest-admin`** only for people who should configure `attest` (console access).
   - Use human groups you actually want to gate in **Policy** (for example `resident`, `kids`, or `ops-engineer`) and select just those groups in the categorized import picker.
   - Use `Policy` to map each group to room/device permissions and assurance bands, and use **Identities → User → Agent grants** for per-person delegations.

## Enrollment

Once setup is complete, `/` is a sign-in page. "Continue with your account"
is one sign-in for everyone: administrators (the `attest-admin` role) land in
the console, everyone else in their enrollment. Enroll always leads to
enrollment.

People enroll themselves at `/enroll`: they sign in through the identity
provider, can record their voice, and choose what each agent may do for them.
Coming back, they see their voice (Record again, Delete my voice) and what
each assistant may do, and can revoke any one of those.
It needs a public OIDC client (authorization code with PKCE) whose redirect URI
is `{publicUrl}/enroll/callback`:

```json
"publicUrl": "http://localhost:8420",
"oidc": { "issuer": "https://idp.example.com/realms/home", "clientId": "attest-enroll" },
"enroll": { "voiceUrl": "https://voice.example.com/enroll" }
```

Signing in links an identity to the provider account and adopts its roles that
`policy.roles` defines, refreshed on every sign-in. The voice recording goes
from the browser straight to the voice producer at `enroll.voiceUrl`, carrying a
single-use ticket; the producer redeems it at `POST /v1/enrollment-tickets/redeem`
to learn which identity it is for. attest never receives audio. Deleting a
voice works the same way with a deletion-only ticket, which the producer
redeems at `POST /v1/voice-deletion-tickets/redeem` before it deletes; see
[the voice producer](producers/voice/README.md#deleting-a-voice). Set
`enroll.voiceProducer` to the producer's principal id so no other producer can
redeem tickets. Requests to `/enroll` under any host other than `publicUrl`'s
are redirected there, because sign-in cookies only work on that host.

Choices saved on the page replace only the delegations the person granted
themselves. Delegations an administrator made (with zones, ceilings, or an
expiry) are shown read-only. `policy.labels` maps permissions to the words the
page shows, e.g. `{"email.send": "Send email as you"}`.

Set `data` to a file path to keep identities, roles, delegations, and settings
across restarts; attest refuses to start if its directory is missing or not
writable. Empty keeps everything in memory. With a data file, the config's
`oidc`, `publicUrl`, and `policy` are seeds: each is applied when it first
appears or changes in the file, replacing the runtime value whole (attest logs
when it overrides a runtime change); otherwise changes made at runtime survive
a restart. `policy.assignments` seeds roles on the first start only. Without a
data file, settings cannot be changed at runtime.

## Development

```bash
go test ./...
```

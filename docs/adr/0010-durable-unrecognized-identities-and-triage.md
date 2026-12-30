# ADR-0010: Durable Unrecognized Identities, Passwordless Local Profiles, and Reference-Crop Triage

- Status: Accepted
- Date: 2026-12-30

## Context

Self-service enrollment (`/enroll`) works for account holders, not for visitors, housekeepers, contractors, or residents walking past cameras before enrolling. Previously, `attest-face` discarded unrecognized detections immediately, causing `Presence` to emit opaque `Unknown subject` rows with no visual reference and no way to identify or group unique unrecognized people across rooms and visits.

An identity and security system must not force amnesia on unrecognized people with arbitrary TTLs or cluster caps. If someone walks through a home today and returns next week, `attest` must recognize them as the same durable unrecognized person until an administrator promotes, merges, or explicitly deletes them.

Additionally, third-party NVR APIs differ in media capabilities (for example, UniFi Protect Integration API v1 serves live `/cameras/{id}/snapshot` frames rather than historical event thumbnails by event ID), so `attest` must decouple media capture and storage behind a clean producer seam without leaking vendor quirks into the core identity model.

## Decisions

1. **Durable Unrecognized Identities (`status: "unrecognized"`):**
   - When `attest-face` detects a face above quality thresholds that does not match any stored embedding (known or unrecognized), it asks `attest` to mint a durable `Identity` (`Unknown #N`, `status: "unrecognized"`) automatically assigned to the built-in deny-by-default `unknown` group.
   - There is **no automatic expiry and no arbitrary cap** on unrecognized identities. Each record persists until an admin promotes it in-place, merges it into an existing person, or explicitly deletes it.
   - Subsequent sightings match against both known and unrecognized embeddings so repeated appearances across rooms collapse onto the same `Unknown #N` record with incremented sighting counts and updated `lastSeenAt`/`lastZone`.

2. **Passwordless Local Profiles & Local Groups:**
   - People do not require an email, password, or external IdP account (`provider: null`, `status: "known"`). Optional profile fields (`relationship`, `email`, `phone`, `notes`) and local policy groups (`housekeeper`, `visitor`, etc.) work in both bundled Ory and read-only BYO IdP modes.
   - `SyncDirectoryOnce` reconciles only identities linked to the active IdP issuer (`ident.Provider != nil && ident.Provider.Issuer == issuer`), leaving local profiles and unrecognized identities untouched.
   - Policy preparation ensures the built-in `unknown` role exists with zero permissions by default (strictly deny-by-default for non-`floor` permissions).

3. **Head-and-Shoulders Reference Crops behind `BlobStore` + Embedding Dedupe:**
   - `attest-face` captures a padded head-and-shoulders JPEG crop (~2.4× face box, max 320px) and stores it behind a narrow `BlobStore` protocol (`put`, `get`, `delete`, `delete_prefix`) defaulting to local disk under `<dataDir>/refs/`.
   - Crops are deduplicated in **embedding space + quality/time window** (up to `maxRefsPerIdentity`, default 8 per identity): near-identical embeddings only replace an existing crop if quality improves meaningfully; distinct angles/lighting save within the cooldown window or while fewer than 3 views exist.
   - Raw crops and embeddings stay strictly inside `attest-face` (never in `attest.json`). Admin views fetch crops over pod loopback (`127.0.0.1:8432`) authenticated with the pod-ephemeral RAM token and gated behind `asConsoleAdmin`.

4. **Atomic, Fail-Closed Triage Operations:**
   - **Promote** converts an unrecognized identity in-place to `status: "known"` with a display name, chosen groups (removing `unknown` unless explicitly kept), and optional profile metadata.
   - **Merge** calls `attest-face` `POST /admin/identities/merge` first (failing closed on non-404 errors), then merges sighting metadata into the target identity, remaps active `fusion` evidence candidates so `Presence` flips immediately, and deletes the source identity.
   - **Delete** calls `attest-face` `DELETE /admin/identities/{id}` first (treating 404 as clean) before removing the identity and its RBAC roles from `attest`.

## Consequences

- Visitors and household members can be triaged in one click from either **Presence** or **Identities → Unrecognized** without forcing `/enroll`.
- Continuous sightings refine each person's running embedding average and maintain a compact, diverse reference gallery without storing redundant frames.
- Storage stays decoupled from `attest`'s core API and ready for an optional S3/MinIO `BlobStore` implementation later.

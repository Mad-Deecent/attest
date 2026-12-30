# attest

An evidence-driven identity assurance layer that fuses perishable signals from sensors and camera integrations into short-lived beliefs, classifies them into assurance bands, and gates agent actions against existing identity providers and authorization engines.

## Language

### Core identity & perception

**Identity**:
A canonical person record identified solely by an immutable UUID, optionally linked to an account at an identity provider. It holds no biometrics.
_Avoid_: User account, profile, principal (reserve principal for the external IdP account)

**External Principal**:
An account in an external identity provider (such as Keycloak or Ory) identified by issuer and subject, linked one-way to an **Identity** to supply read-only roles and groups.
_Avoid_: Local user, login

**Source Alias**:
A person label emitted by an external **Integration** (such as a camera face-recognition name) explicitly aligned to one canonical **Identity**.
_Avoid_: Username, display name, auto-merged identity

**SubjectRef**:
An opaque, source-bound perception lifetime (one tracked person, one spoken utterance) tagged with a zone context. It is not a person.
_Avoid_: Session, user, identity

**Evidence**:
A calibrated report from a **Producer** about a **SubjectRef**, expressed as log-likelihood ratios over candidate **Identities** (or empty when nobody matched).
_Avoid_: Confidence score, raw biometric, assertion

**Association**:
An explicit assertion that two **SubjectRefs** belong to the same perceived someone, required before **Evidence** from separate subjects can fuse.
_Avoid_: Merge, identity link

**Belief**:
The transient posterior distribution over who a **SubjectRef** is, resolving to `resolved`, `unknown`, `ambiguous`, or `conflicted`. Ambiguity always resolves to no leader.
_Avoid_: Credential, login session, token

**Calibration Profile**:
A versioned mapping fitted on real trials that converts a **Producer**'s raw similarity scores into honest log-likelihood ratios.
_Avoid_: Threshold, sensitivity slider

### Assurance & policy

**Assurance Band**:
A named predicate over a **Belief** combining minimum posterior confidence, maximum evidence age, minimum independent modality groups, and optional co-presence (`floor`, `presumed`, `confident`, `corroborated`).
_Avoid_: Trust tier, risk level

**Modality Anchor**:
The physical property determining how a modality proves location: line-of-sight modalities (such as `face`) anchor a subject inside a zone, whereas acoustic modalities (such as `voice`) corroborate identity and carry cross-zone bleed risk.
_Avoid_: Generic sensor input

**Origin Zone**:
The zone where a subject is currently perceived when a **Decision** is evaluated.
_Avoid_: Source room, user location

**Target**:
The zone or specific device an agent requests to act upon; defaults to requiring **Origin Zone** equality unless cross-zone access is explicitly enabled.
_Avoid_: Scope, destination

**Permission**:
A named capability governed by a minimum **Assurance Band**, allowed agents, role/group rules, optional **FGA Check**, and **Origin Zone** scope.
_Avoid_: Action (when talking about policy rules)

**Delegation**:
A person's explicit, revocable grant permitting an agent to request specific **Permissions** on their behalf once recognized.
_Avoid_: Role assignment, standing token

**Guardrail**:
An administrator-imposed restriction on a **Delegation** (zones, band ceiling, or expiry) shown read-only to the person it constrains.
_Avoid_: Override, admin grant

**FGA Check**:
A relationship-based authorization query sent to an external engine (such as OpenFGA, SpiceDB, or Ory Keto), optionally pushing live assurance band and zone context.
_Avoid_: Role matrix, ACL

**Decision**:
The explainable three-party verdict (`allow` or `deny`) answering whether an agent may exercise a **Permission** for the believed **Identity** right now, carrying its causal chain and `validUntil`.
_Avoid_: Auth response, token check

### Integrations & operations

**Producer**:
An authenticated source of **Evidence** (voice, face, or track associator) operating outside **attest** so raw media and biometric templates stay local to the producer.
_Avoid_: Sensor agent, plugin, collector

**Integration**:
A first-class connector that adapts an external NVR or perception system (such as UniFi Protect or Frigate NVR) into **Evidence**, camera-to-zone mappings, and **Source Aliases**.
_Avoid_: Driver, sync job

**Transport**:
The wire protocol carrying **Evidence** or erasure hooks between a **Producer** or **Integration** and **attest** (`HTTP/OIDC`, `MQTT`, `Signed Webhook`, or `gRPC`).
_Avoid_: Pipeline, webhook (when speaking generally)

**Voice Bolt-on**:
Routing live camera audio streams (`RTSPS` or `go2rtc`) from a connected **Integration** into an external voice **Producer** to add speaker attribution and a second independent modality. Resolved stream tokens stay strictly off browser APIs and out of `attest.json`.
_Avoid_: Built-in microphone, audio recording

**Stream Resolver**:
An optional **Connector** capability (`StreamResolver`) that resolves a camera's live audio stream URL on demand using the integration's stored **Secret Envelope**, exposing it only to authenticated voice **Producers** via `GET /v1/producers/voice/streams` for `ModeActive` integrations.
_Avoid_: Stream proxy, RTSP relay

**Shadow Mode**:
An observe-only registration state where incoming **Evidence** is validated and tracked for schema and calibration drift without affecting live **Beliefs**, zone reachability, or **Decisions**.
_Avoid_: Dry run, disabled, test mode

**Connector**:
A decoupled adapter behind a narrow interface that probes an external **Integration** and discovers its normalized devices without leaking vendor schemas into `attest`'s core API or UI.
_Avoid_: Plugin, driver, vendor client

**Discovered Device**:
A normalized camera or sensor reported by a **Connector** carrying its category (`camera`, `motion_sensor`, `entry_sensor`, `other`), online state, and explicit capability flags (`faceRec`, `hasMic`, `motion`, `contact`) — keeping anonymous occupancy sensors distinct from identity-bearing **Modality Anchors**.
_Avoid_: Raw entity, asset

**Secret Envelope**:
An AES-256-GCM encrypted representation of a write-only **Integration** or **Directory** credential (bound with scoped associated data) keyed by the out-of-band `ATTEST_SECRETS_KEY` so plaintext secrets never rest in `attest.json` or return over HTTP.
_Avoid_: Encoded key, masked token

**Directory**:
The identity provider source behind a narrow `DirectoryReader` (and, for bundled Ory only, `DirectoryWriter`) seam that hydrates users and **Directory Groups** into the console on startup, periodically, and on demand. BYO directories are strictly read-only.
_Avoid_: User database, local auth table

**Directory Group**:
A named role or group hydrated from or managed in the **Directory** (`system` access roles such as `attest-admin`, `realm_role`, `group`, or `custom`) that can be imported via the categorized picker and bound to **Permissions** in `Policy`.
_Avoid_: Tag, bucket

**Event Stream**:
A supervised, reconnect-backed live event feed from an **Integration** behind the optional `StreamWatcher` capability (such as UniFi Protect's WebSocket `/subscribe/events` or Frigate MQTT). Events obey **Shadow Mode** and **Modality Anchor** invariants identically to webhooks.
_Avoid_: Live tail, polling job

### Unrecognized identities & triage

**Unrecognized Identity**:
A durable, non-expiring **Identity** (`status: "unrecognized"`, e.g. `Unknown #1`) automatically minted for a unique unrecognized person detected by a **Producer** and assigned to the built-in deny-by-default `unknown` group. It persists indefinitely until promoted to a **Local Profile**, merged into an existing **Identity**, or explicitly deleted.
_Avoid_: Temporary guest, expiring cluster, anonymous session

**Local Profile**:
A passwordless, email-optional **Identity** (`provider: null`, `status: "known"`) carrying optional contact, relationship, and notes metadata plus local policy groups, so visitors, staff, and family members never have to complete `/enroll` or create an identity-provider account.
_Avoid_: Shadow account, guest login

**Reference Crop**:
A padded head-and-shoulders JPEG snapshot (stored outside `attest.json` behind the producer's **BlobStore** seam) deduplicated in embedding space and by quality/time window, proxied read-only over pod loopback to authenticated admins for visual triage.
_Avoid_: Raw camera archive, biometric upload

**BlobStore**:
A narrow producer storage seam (`put`, `get`, `delete`, `delete_prefix`) holding **Reference Crops** independently of `attest.json` — backed by local disk by default, with an S3/MinIO-compatible adapter slot behind the same interface.
_Avoid_: Image database, media cache

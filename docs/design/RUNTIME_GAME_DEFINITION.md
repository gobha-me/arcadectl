# Runtime GameDefinition interface — A1 design

## 1. Summary and safety contract

**Status:** proposed, design only ([#272](https://github.com/gobha-me/arcadectl/issues/272)).
A2–A4 (#273–#275) remain blocked until Arete's approval of this design and
Atlas's sign-off are both recorded on #272. No implementation is authorized by
this document. This is the versioned extension contract for #30 and the Done
requirement that an author can deploy a new third-party game in less than one
working day, using documentation alone, without changing or rebuilding Arcadectl.

**Decision.** The installer owns the cluster-scoped catalog infrastructure.
The catalog has four distinct artifacts.

1. The **CRD schema** defines the versioned Kubernetes storage and admission
   shape for revision objects.
2. An immutable **`GameDefinition` revision object** stores one admitted spec
   and an immutable evidence envelope containing the original signed wire
   `apiVersion`, canonical spec, detached signature with `keyId`, and
   certification evidence bound to the canonical digest and image digests.
3. A single platform-managed **`CatalogIndex`** is the sole authority for active
   pointers and the monotonic `catalogGeneration`. Only the catalog controller
   may write it, using compare-and-swap (CAS) on its resource version.
4. A **portable signed manifest** is the authoring and distribution artifact.
   Its accompanying signature and conformance evidence become the immutable
   evidence envelope at install and travel with the revision in offline exports.

The API, controller, OpenAPI generator and installer reverify that envelope on
load, relist and offline import against configured trust policy. Revision
`status` is diagnostic only and carries no active pointer or trust authority.
Exports preserve the index and revision evidence. The installer manages all
platform infrastructure and accepts only the typed definition format.

Today `internal/catalog/catalog.go` compiles `factorio.Definition()` into the
catalog; `internal/platform/game/definition.go` contains a Go `SettingsRenderer`
function pointer, and `settings.go` validates its output. Replace the registration
and function pointer with the following bounded data contract. The existing
[architecture extension test](../ARCHITECTURE.md#extension-test) and data
ownership, backup, restore and destruction fences are unchanged.

Runtime admission (#274) must run the resulting definition through
`game.Definition.Validate` before registration so generated settings schemas
pass the same [compilation checks](../ARCHITECTURE.md#game-adapter-contract)
as built-in adapters.

### Proposed v1alpha1 shape

All names and commands in this document are proposed interface spellings, not
features available today. The author-facing schema is published with the tooling.
The CLI and administrative admission boundary strictly parse raw YAML or JSON
before sending any object to Kubernetes. Reject duplicate keys and unknown
fields recursively using the declared wire schema, before YAML conversion or
CRD pruning can erase them. Also reject unsupported versions and implicit
coercion. Only the dedicated installer/catalog authority can submit revision
creates, and the webhook independently decodes and verifies the original
payload from the evidence envelope and checks its projection against the
admitted object. Ordinary clients cannot bypass raw admission by writing the
CRD directly. No arbitrary JSON extensions or executable module references.

| Field under `spec` | Contract |
| --- | --- |
| `id`, `revision`, `displayName` | DNS label game ID, positive immutable integer revision, readable name (1–80 characters). Object name `<id>-r<revision>`. |
| `versions` | Nonempty bounded list of distinct game-version labels, each with an exact OCI image reference `repository@sha256:<64 hex>`; no tags at execution, no operator-selected repository. |
| `identity` | Positive numeric UID, GID and fsGroup; same certified identity for the image and materializer; never root. |
| `endpoints` | Unique named TCP/UDP ports 1–65535, scopes `player`, `admin`, `internal`; at least one player endpoint. Only player endpoints exposed, on identical Service and container ports. |
| `readiness` | `TCP` with named player TCP endpoint; `PrivateExec` with named private TCP endpoint; optional omission, reported as `readiness: unprobed` in status (F6). |
| `persistentPaths` | Nonempty list of named clean absolute non-root container directories, pairwise nonoverlapping, backed by independent retained claims. No host paths. |
| `targets` | Nonempty list of named files nested strictly inside persistent roots; no overlapping targets; one fixed mode `0444`, replace every start. |
| `settings` | Closed, bounded field descriptors (§4), compiled to the selected game's JSON Schema. |
| `renderer` | Exactly one of `declarative` or `imageHelper` (§3), no user-supplied commands. |
| `capabilities` | `coldBackup`, `restore` booleans (restore requires backup). Must be demonstrated where true. |
| `shutdownGraceSeconds` | Integer 30–300, default 30; omission on new or migrated legacy records resolves to 30. Maps only to Pod `terminationGracePeriodSeconds`, with no hook or custom signal. Replaces the unused `GracefulShutdown` boolean; #379 tracks implementation. |

Platform limits proposed for v1alpha1: 256 KiB canonical definition, 32 versions,
16 endpoints, 8 persistent roots, 16 targets, 64 settings fields; total rendered
output at most 64 KiB. Bound inputs before parsing or rendering. Names are stable
identifiers. Compute the canonical spec digest from the wire `apiVersion` and
canonical wire spec before Kubernetes defaulting or conversion. Sign that
digest with a detached Ed25519 signature carrying `keyId`. Wire `apiVersion`
selects schema and canonicalization rules. `spec.revision` identifies an
immutable release of one game independently of the schema.

All four binaries must strictly read both schema versions N and N−1 using
version-specific decoders. Activation requires the wire schema to be supported
by every active API and controller replica, with the minimum supported schema
ceiling across those replicas as the activation gate. A missing capability
report blocks activation. Preserve a supported read path for every retained
pinned revision, including revisions older than N−1 where applicable. Preserve
original signed bytes through storage conversion. Refuse rollouts or rollbacks
that would strand a retained pin or leave an active schema unreadable.

A `ValidatingAdmissionWebhook` with `failurePolicy: Fail` requires verified
signature and certification evidence, enforces spec and evidence immutability
on existing `<id>-r<revision>` objects, and checks every version image against
the administrator-configured registry/repository allowlist in addition to
digest syntax. Keep `status` as a CRD subresource with write access restricted
to the catalog controller service account. Admin activation requests go to
the catalog controller through the installer/API.

The trust bundle accepts multiple keys. For zero-downtime rotation, distribute
the new key alongside the old key to all four consumers before switching
signers. Keep historical verification keys available for retained revisions.
Distribute an explicit revoked-key and revoked-digest list covering signing
keys, canonical definition digests and image digests. Commit-time policy
blocks new installs, activations, creates, upgrades, restores and starts
involving revoked artifacts. Preserve read-only inspection, safe stop, cold
backup and decommission of already-pinned worlds; expose revocation in
diagnostics. Retain historical evidence for audit.

### Install, upgrade, remove and consistency

- Author publishes manifest, signature, image(s) and conformance report (#277).
  Admin runs `arcadectl definition validate`, then `definition install FILE`
  through the authenticated administrative boundary. Validation is local and
  server-side; installation is idempotent by canonical digest. A different spec
  at the same ID/revision is a conflict. An admitted but inactive revision cannot
  be selected for new deployments. Only the dedicated installer/catalog authority
  may create definitions or activate them; ordinary server operators cannot.
- Activate a revision by controller CAS on the index after the API and
  controller have verified the revision and the schema capability gate passes.
  Increment `catalogGeneration`. A new create pins exact definition UID,
  revision, canonical digest and image digest. Stale generation or pointer
  yields a conflict and refresh. No fallback to another revision.
- Upgrade means install a new immutable revision, certify it, then activate it
  for new servers. Existing servers, backups, restores and retained worlds keep
  exact revision and digest references. A server upgrade is an explicit admin
  operation, checks target schema/settings and path/identity compatibility, and
  uses existing cold-operation fences; incompatible changes need a separately
  supported data migration, not an implicit rewrite. Rollback selects a retained
  certified revision explicitly; it cannot reverse a game-world format upgrade.
- Deactivate blocks new creates and preserves reads, safe stop, cold backup,
  restore and decommission of pinned worlds subject to trust and removal
  fences. Removal has two phases. First, for an inactive revision, the
  controller persists a `removing` tombstone in the index by CAS, bumps the
  generation and holds a revision deletion finalizer. Treat either the
  tombstone or a revision `deletionTimestamp` as removing. Second, scan
  authoritatively for references in live and stopped servers, in-flight
  operations, backups and retained worlds. Finalize deletion only once the
  scan proves zero references. Keep the tombstone and finalizer if any
  reference exists or completeness is uncertain. Removal never deletes
  PVCs, backups or images.
- Serialize activation, removal and reference commits through a durable
  controller-owned catalog fence, with direct writes that create or change
  pins forbidden by admission/RBAC. Before persisting a create, upgrade or
  restore pin, commit-time admission checks `!removing`, exact identity, trust,
  and the applicable active pointer/generation under that fence. Hold the
  fence through durable pin persistence or confirmed abort, including across
  timeouts and controller restart. Persist operation reservations before
  external work and count them as references until the resulting pins are
  durable or the operation is confirmed aborted. A webhook check alone
  cannot span the Kubernetes write. A commit that wins the fence is visible
  to the later removal scan. A tombstone that wins blocks the commit.
  Cold backup and decommission may preserve an existing pin by durably
  transferring it under the same fence before releasing its original reference.
- Fail closed on invalid, missing or unverifiable definition references: no
  start, create, update, destructive action or guessed defaults. Preserve
  observed state and report the exact reason; stop/deactivation must still be
  possible using the already-owned runtime identity, without resolving game data.
  Never silently substitute a built-in definition. Continue independently for
  known valid revisions; catalog unavailability isn't permission to mutate.

All four catalog consumers share a common loader and immutable snapshot contract:

| Consumer | Runtime behavior |
| --- | --- |
| Controller | Initial list then watch admitted revisions and active index; reconcile only exact pinned revisions, not latest by ID. Validate signature/digest and schema; report loaded generation; use last verified exact revision only for already-pinned non-mutating observation or safe stop during outage. |
| API | Same list/watch and validation; discovery publishes active generation and per-game revision/version schema; create/configure validate selected/pinned revision, use optimistic preconditions, reject stale writes. No success if controller cannot resolve the exact revision. |
| OpenAPI generator | Read the same admitted snapshot from cluster (or a verified exported snapshot for offline builds); emit generation and stable per-revision schema identifiers. No compiled catalog or mandatory regeneration/release on install. Static OpenAPI uses an open typed map for `settings` (`type: object`, `additionalProperties: true`) annotated with the discovery binding. The API enforces the closed schema for the selected or pinned revision at runtime. |
| Installer | Read/verify the cluster catalog before cold-world checks, not its own compiled list. Use the ordered legacy migration below. On upgrade, preserve catalog resources and pinned revisions; read exact versions from live state. For F3 unknown-game handling, distinguish an installed third-party revision (normal cold checks) from a missing/invalid/unreadable revision (report game, object and missing digest, refuse unsafe migration). Read-only inspection and safe stop remain available, not a blanket refusal merely because game ID was absent at build time. Never infer paths or skip cold checks. |

A replica advertises a ready `catalogGeneration` only after both the index and
revision watches have caught up to a consistent snapshot for that generation,
including every revision referenced by the index and retained pins. Use the
index's revision-list resource version as the revision-watch watermark and
verify its referenced UIDs and digests. Treat Kubernetes resource versions as
opaque and use watch progress or a fresh consistent list to establish the
barrier. Re-establish completeness and reverify after relist or watch loss. API writes
fail closed with a retryable conflict until the API and the reconciling
controller replicas report the same verified generation. The commit fence
still checks authoritative state.

Discovery publishes closed schemas keyed by (game, revision, version), with
no global `oneOf` because valid games may have overlapping settings shapes.
Create uses the selected game. Configure uses the existing server's pinned
game. A2 must prove this with two overlapping schemas and valid selected-game
writes, including generated-client serialization of game-specific settings.
Diagnostic stored responses (#326) remain distinct from write schemas, and
discovery is version-bound (#188).

### Legacy migration and rollback

Run these steps in order and make each retry idempotent.

1. Install the signed Factorio definition revisions as inactive data.
2. Backfill `(definitionUID, revision, canonicalDigest, imageDigest)` from
   authoritative existing state onto every live and stopped server, in-flight
   operation, backup and retained-world record. Fence reference writes during
   the inventory and backfill so no new unpinned records slip through. If any
   pin cannot be proven, block activation and keep the built-ins.
3. Activate the catalog index only after verified backfill and the schema
   capability gate passes. Resume writes and drop built-ins only after the
   new generation is ready and cutover succeeds.

A rollback installer or controller must preserve pins byte-for-byte and
continue resolving them exactly, or fail closed on an unsupported active
catalog schema. Block a rollback that cannot preserve pins before any writes.
A catalog rollback never strips pins or reinterprets retained worlds.

### Fixed safety boundary

- Readiness is TCP-only or fixed in-image `PrivateExec` at
  `/arcadectl/readiness`; no manifest-supplied probe command, HTTP or UDP probe.
  A private helper emits no endpoint/credential details. No-probe readiness
  is explicitly reported as `readiness: unprobed` and supplies no application-level probe result.
- All runtime images are digest pinned and run non-root at declared UID/GID;
  platform security context, restricted capabilities, no privilege escalation,
  no host namespaces/mounts or service-account token in game containers. Image
  certification checks behavior, not merely declared `USER` metadata.
- LoadBalancer only; Talos target cluster has confirmed active MetalLB. No
  NodePort, hostPort or external port remapping. Only player ports exposed.
- No raw Kubernetes objects, shell commands, host paths, inline secrets,
  free-form env/args, arbitrary sidecars or pod templates in definitions. Image
  authors may ship reviewed application code and entrypoints, not platform hooks.
  Settings are non-secret; existing backup/restore RBAC and isolation remain.
- Admin-only install/activation/removal, signed artifact verification, registry/repository
  allowlisting, digest pinning and conformance, with audit trail of actor and revision. Signing
  is provenance, not proof of safe behavior. Treat game and helper images as
  untrusted workloads, not as extensions of API/controller privileges.

**Factorio baseline guard:** continue supporting `PrivateExec` readiness at
`/arcadectl/readiness` and read-only `0444` persistent configuration targets
atomically replaced on every start. Factorio-as-data at C2 (#275) must be
expressible without waiting for E3 or E4-F6. Neither the optional future launch
contract nor future readiness modes may become a baseline dependency.

## 2. One-day author walkthrough (Arete item 1)

Example: vanilla Minecraft Java Edition, a real third-party game (not the
OpenTTD acceptance adapter). Java Edition offers TCP 25565 and a flat
`server.properties`; see the [official server download](https://www.minecraft.net/en-us/download/server)
and [setup guide](https://help.minecraft.net/hc/en-us/articles/360058525452).
Use an authorized distribution of the official server and a compatible pinned
JRE. The official server is a JAR, not a certified non-root container, so build
a small game-owned wrapper. No claim of a tested existing image is made here.
This is a prospective timed walkthrough, not completed conformance evidence.
Prerequisites: installed platform and conformance kit, test namespace with
LoadBalancer, registry with supported anonymous read access and authorized
artifact distribution, signing key/trust and repository allowlist configured, normal container tooling,
admin available for activation, legally authorized server use. If the artifact
cannot be distributed under its terms, choose a legally redistributable game;
do not bypass licensing or registry constraints.

| Step | Author action, using this contract and kit docs only | Budget |
| --- | --- | ---: |
| 1 | Choose a specific vanilla release and matching JRE; record upstream checksums, terms and TCP 25565; inspect generated properties and save directory in local test. | 30 min |
| 2 | Build derivative image with pinned base and JAR checksum, numerical `USER 10001:10001`, writable `/data`, fixed entrypoint; explicitly test non-root with mounted volume, no capabilities, no root bootstrap. | 75 min |
| 3 | Image entrypoint copies platform-owned `/data/arcadectl/server.properties` into writable `/data/server.properties` each start; copies the EULA target to `/data/eula.txt` only after explicit operator acceptance. Launch Java in `/data`, with fixed memory budget and `nogui`, forwarding termination via exec. Disable RCON/query; keep online authentication enabled. Game writes only below `/data` (including world and actual properties); never chmod or overwrite the 0444 source. Test startup, stop and restart. | 45 min |
| 4 | Push authorized wrapper to supported registry; obtain manifest digest, complete provenance and image scan. Fill definition below with actual published digest and chosen version. | 30 min |
| 5 | Run `arcadectl definition validate minecraft.yaml`; inspect `definition render` with sample settings; fix field-level errors and test invalid input. | 30 min |
| 6 | Run `arcadectl definition conformance minecraft.yaml` (#277): non-root, settings, TCP connect, save/stop, backup/restore, retained data and restart, image checks. Sign exact manifest digest and evidence after green result. | 90 min |
| 7 | Admin installs and activates using `definition install minecraft.yaml` with signature/evidence; check `definition list` for admitted revision and generation. | 20 min |
| 8 | Open operator web page, select Minecraft and version, confirm EULA after reading it, fill fields, deploy; observe Ready and the LB address, connect a matching client, save, stop/start and reconnect. | 40 min |
| 9 | Record evidence, remove test server through decommission (retain world), retire test revision if no references remain; document any blocker instead of patching core. | 30 min |
| | **Total** | **390 min (6 h 30 min)** |

Budget includes a 90-minute margin in an eight-hour day. No step asks the author
to read Go, Kubernetes planner internals or modify CI. The kit must document
command arguments, signing and verification; the timed acceptance measures actual
elapsed author work including corrections. A missing prerequisite or failed
non-root/conformance check is a recorded blocker, not a waiver.

Illustrative manifest (substitute the two bracketed values with the real version
and registry digest; placeholders intentionally fail validation):

```yaml
apiVersion: platform.arcadectl.io/v1alpha1
kind: GameDefinition
metadata:
  name: minecraft-java-r1
spec:
  id: minecraft-java
  revision: 1
  displayName: Minecraft Java
  versions:
    - version: "<chosen-version>"
      image: "<published-repository>@sha256:<64-hex-digest>"
  identity: {uid: 10001, gid: 10001, fsGroup: 10001}
  endpoints:
    - {name: game, protocol: TCP, port: 25565, scope: player}
  readiness: {mode: TCP, endpoint: game}
  persistentPaths:
    - {name: world, path: /data}
  targets:
    - {name: properties, path: /data/arcadectl/server.properties}
    - {name: eula, path: /data/arcadectl/eula.txt}
  settings:
    motd: {label: Server message, help: Message shown in the server list,
           type: string, default: Welcome, minLength: 1, maxLength: 80,
           restartRequired: true}
    maxPlayers: {label: Player limit, help: Maximum simultaneous players,
                 type: integer, default: 10, minimum: 1, maximum: 20,
                 restartRequired: true}
    acceptEula: {label: Accept Minecraft EULA, help: Read the publisher terms before accepting,
                 type: boolean, default: false, allowed: [true], explicitConsent: true, restartRequired: true}
  renderer:
    mode: declarative
    files:
      properties:
        format: keyValue
        map: {motd: {field: motd}, max-players: {field: maxPlayers},
              server-port: {literal: 25565}, online-mode: {literal: true},
              enable-rcon: {literal: false}, enable-query: {literal: false}}
      eula:
        format: keyValue
        map: {eula: {field: acceptEula}}
  capabilities: {coldBackup: true, restore: true}
  shutdownGraceSeconds: 120
```

`acceptEula: false` is an intentionally unaccepted form initial value, not a
valid deploy default; the explicit-consent rule in §4 requires a user action.
The wrapper is game-owned code only; the platform sees declared ports, identity,
paths and rendered bytes. Check that source files stay 0444 even after startup,
that the writable copies are owned by the non-root identity, and that restored
world settings replay the verified rendered artifact for the restored operation on the next start.

## 3. Renderer choice made for the author (Arete item 2)

Start with **declarative (a)**. Choose a serializer and map settings to file
fields, not a template language. Only use **image helper (b)** when the map
cannot express the result. Both produce the same exact named target byte map;
platform validates outputs and materializes them, never accepts paths from the
renderer. The operator does not choose a renderer or supply any helper inputs
other than validated settings.

| Signal | Choose | Why |
| --- | --- | --- |
| Flat JSON object, INI section/key pairs, key=value properties, XML root and direct scalar children | (a) | Typed scalar mapping and escaping are sufficient. |
| Rename a setting, emit a constant, apply a bounded scalar default | (a) | No game code needed. |
| Arbitrarily nested config, arrays, repeated XML elements | (b) | Avoid introducing a recursive template language. |
| Computed fields, conditional layout, derived values | (b) | Put computation in game-owned code. |
| Cross-field validation or upstream-specific encoding | (b) | Return structured field errors before deploy. |
| Credentials, dynamic destinations, arbitrary pod changes | Neither | Outside this contract; use a separately reviewed typed extension or another game. |

Declarative format details: all mappings contain exactly one of `field` or
`literal`; fields reference declared scalar settings. JSON uses typed values;
INI uses named sections and keys; keyValue is Java-properties-compatible
escaping with `=` delimiter; XML uses a declared root and direct child names.
Each serializer owns escaping, produces deterministic UTF-8 (stable sorted
keys, LF and trailing newline), and rejects invalid names, duplicate output
keys, NUL and invalid control characters. No interpolation, includes, loops,
raw XML, file reads or expression evaluation. For example:

```yaml
renderer:
  mode: declarative
  files:
    server-config:
      format: json
      map:
        max_players: {field: maxPlayers}
        allow_guests: {literal: false}
```

For `maxPlayers: 10`, the output is a JSON object with `allow_guests: false`
and `max_players: 10`, under the target key `server-config` only.

Helper example (for Factorio's nested visibility object):

```yaml
renderer:
  mode: imageHelper
```

The selected digest-pinned game image ships a fixed executable
`/arcadectl/render-settings`. It reads one canonical JSON settings object on
stdin and returns exactly one JSON envelope on stdout, e.g.:

```json
{"files":{"server-settings":"{\"name\":\"Example\",\"visibility\":{\"public\":false,\"lan\":true}}\n"}}
```

For a validation failure, return `{"errors":[{"field":"visibility","rule":"enum","fix":"Choose private or lan"}]}`
with nonzero exit; no partial files. Field paths must refer to declared fields
(or `settings` for a whole-object error); sanitize and cap diagnostics, do not
reflect raw values. The helper path is platform-defined, not a manifest command.
The platform launches a disposable worker from the selected game image at the
declared non-root UID/GID. Send only bounded canonical settings on stdin.
Use `automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`,
`allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]` and
`seccompProfile: RuntimeDefault`. Allow a size-limited scratch `emptyDir`,
zero PVCs and zero Secrets, with no host access. Enforce default-deny ingress
and egress NetworkPolicy, including TCP and UDP DNS port 53. Dedicated worker
admission verifies these restrictions before launch. Only the trusted
platform can launch workers. Proposed resource limits are 10 seconds,
128 MiB memory and one CPU.

Collect stdout over a dedicated, authenticated platform-controlled process
stream scoped to the worker UID and render operation, with verified exit
status. Never consume unrestricted pod logs as trusted output. Cap the
envelope at 256 KiB while reading and decoded files at 64 KiB in total.
Reject timeouts, overflow, malformed JSON, duplicate or extra keys, invalid
UTF-8 or NUL in decoded files, unexpected exit status, mismatched worker
identity or unavailable isolation. Treat stderr as untrusted and bounded.
Authenticated preflight render requests have per-caller and global concurrency
caps. Reject excess requests with a retryable response before launching workers.

Bind each config operation to
`(canonicalSpecDigest, imageDigest, canonicalSettingsJSON, renderedOutputDigest)`.
Persist the platform-validated non-secret bytes and digest with the operation
and its backup metadata. The controller verifies the binding and target set.
Cold restore replays the exact verified bytes from backup without rerunning
the renderer. If no verified result exists for a new operation, validate and
render before starting. Identical inputs must yield identical output, verified
with repeated conformance runs. Helper errors cannot trigger restart or
mutation.

The F14 fixed, platform-owned materializer consumes the validated bytes from
either renderer. It runs as the declared non-root UID/GID with the declared
Pod fsGroup, independent of the game image's `imageHelper`. It opens the
mounted persistent root and resolves the verified target directory relative to
that root using directory descriptors with
`openat2(RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS)` (or a Go `os.OpenRoot`
implementation with equivalent no-symlink enforcement). Reject symlink
components and resolve all temp-file and rename operations relative to the
verified directory descriptor. Exclusively create a temporary file there,
write the validated bytes, set mode `0444`, fsync the file, atomically rename
over the target, and fsync the directory. Run the entire sequence as the
declared non-root UID/GID. Fail closed if the safe traversal or write fails.
The pinned platform materializer handles newly declared identities through
data alone, with zero per-game Go branches or platform image rebuilds.

## 4. Operator settings form spec (Arete item 3)

Each field descriptor is the single source for the JSON Schema and form metadata.
The schema is closed (`additionalProperties: false`); only declared scalar
fields are editable in v1alpha1. The operator never sees a raw JSON textarea as
the primary path. Required metadata:

| Descriptor | Requirements / UI behavior |
| --- | --- |
| Field key | Stable unique identifier; error location and API JSON property name. |
| `label`, `help` | Nonempty plain text; accessible label and help next to control, escaped by UI, no HTML or links interpreted from author text. |
| `type` | `string`, `integer`, `number` or `boolean`; text, numeric input, select or checkbox, respectively, with enum rendered as a select. |
| `default` | Typed, validated initial value; applied only on create when absent, never silently on existing stored settings. Explicit consent is the sole special case below. |
| Allowed range/options | String length bounds or finite `allowed` enum; numeric minimum/maximum or enum; boolean allowed set (both values by default only if explicitly declared). Type and bounds are enforced without coercion. |
| `restartRequired` | Mandatory boolean; badge and change summary. Baseline config is replace-on-start, so mapped settings must declare true. False is reserved for fields with demonstrated live behavior; reject it in v1alpha1 rather than promise hot reload. |
| `explicitConsent` | Optional boolean, only for boolean `allowed: [true]`; false initial value requires an explicit true submission (never auto-defaulted or prechecked). |

For the walkthrough `acceptEula` descriptor additionally declares
`explicitConsent: true`. The initial false is UI-only, not a schema default;
write schema requires true. Normal defaults must satisfy the write schema.
All fields are required after defaults; absent consent is an inline error.
For Factorio optional historical maxPlayers/description, migration expands
existing semantics explicitly (zero/unlimited and empty description), rather
than retroactively invalidating saved settings.

Option discovery integrates with [#187](https://github.com/gobha-me/arcadectl/issues/187),
[#188](https://github.com/gobha-me/arcadectl/issues/188) and
[#192](https://github.com/gobha-me/arcadectl/issues/192): the authenticated API
returns installed active game IDs/display labels, selectable versions with exact
image digests and revision identity, and version-bound settings schema plus field
metadata, required keys, defaults, ranges/options, restart requirements and
capabilities. Proposed read contract `GET /v1/games` then
`GET /v1/games/{id}/versions/{version}/options?revision=...`; final route names
must align with those issues. Include catalog generation, revision digest and
ETag. Existing-server discovery uses the pinned revision even if inactive.
Do not derive form options from the global OpenAPI schema or a second backend.
The [UI action contract](../UI.md) remains authoritative for mutations;
new definition administration is a separate admin-only control, not a server
form action. No direct Kubernetes access.

On game/version selection fetch schema; discard stale in-flight responses.
On configure use stored settings (including diagnostic state if invalid), not
create defaults. Show required markers, allowed choices, help, and restart
badges with readable text or icons so required fields and restart requirements
remain distinguishable without colour alone (WCAG 2.1 SC 1.4.1). Validate on input/blur, show rule and fix next to the field, focus first
invalid field and disable deploy while invalid. A non-mutating authenticated
validation request uses exactly the selected revision, same validation and
renderer as the write path; required for helper cross-field errors before
submit. Return structured `field`, `rule`, `fix` errors and a verified render
binding; invalidate it on any edit or stale generation. Server repeats validation
on write and returns 422 for invalid values or 409 for stale revision, without
mutation. Show restart-required confirmation and apply through the existing
configure/start lifecycle; no silent live changes. Authorization, operation
fences and destruction confirmation are unchanged.

## 5. Author-facing validation errors (Arete item 4)

`definition validate` exits nonzero with stable error code, JSON pointer,
violated rule and actionable fix, ordered by pointer; supports JSON output for
LLM authors. Admission repeats structural and trust checks; conformance checks
behavior a schema cannot prove. All failures block certification/activation;
settings failures also block deploy. Examples (A = admission, V = validate,
C = conformance; runtime render/write repeats applicable checks):

| Field | Rule / example failure | Fix | Enforcement |
| --- | --- | --- | --- |
| `apiVersion` | Unsupported version | Use published v1alpha1 schema | V, A |
| `spec.id` | Invalid DNS label | Use lowercase hyphenated identifier | V, A |
| `spec.revision` | Same revision different digest | Increment revision and re-sign | A |
| `spec.versions[0].image` | Mutable tag or missing digest | Publish and pin exact SHA-256 | V, A |
| `spec.versions[*].image` | Registry or repository is unapproved | Use an approved repository on a supported registry or request admin authorization | A |
| `spec.versions` | Duplicate version label | Keep one digest per label | V, A |
| `spec.identity.uid` | Zero/root | Certify positive UID | V, A, C |
| `spec.identity.gid` | Image cannot write as declared GID | Correct wrapper and test mounted directory | C |
| `spec.endpoints[0].port` | Outside 1–65535 | Set valid listening port | V, A |
| `spec.endpoints` | Duplicate protocol/port | Remove duplicate (TCP and UDP may share number) | V, A |
| `spec.endpoints` | No player endpoint | Declare actual player endpoint | V, A |
| `spec.readiness.endpoint` | UDP endpoint for TCP probe | Select player TCP or certified private TCP helper | V, A, C |
| `spec.readiness.mode` | Arbitrary exec command | Use fixed PrivateExec helper | V, A |
| `spec.readiness` | Helper missing or leaks private details | Install silent `/arcadectl/readiness` and retest | C |
| `spec.persistentPaths[0].path` | Relative/root/overlapping path | Use distinct clean absolute container directory | V, A |
| `spec.targets[0].path` | Outside persistent root | Move target below declared root; adapt image | V, A |
| `spec.targets` | Empty or overlapping targets | Declare nonoverlapping real config targets | V, A |
| `spec.targets[0].mode` | Unknown field attempting writable override | Remove override; use game-owned copy | V, A |
| `spec.settings.maxPlayers.default` | Default outside range | Choose valid integer | V, A |
| `spec.settings.motd.help` | Help missing | Describe the setting in plain text | V, A |
| `spec.settings.motd.restartRequired` | False for materialized config | Mark restart required | V, A |
| `spec.renderer.files.properties.map` | Undeclared field reference | Declare field or correct name | V, A |
| `spec.renderer.files` | Missing or extra target | Match exact target names | V, A, C |
| `spec.renderer.files.*.map.*.literal` | Invalid UTF-8, NUL or size limit exceeded | Use bounded UTF-8 literal content without NUL | V, A, C |
| `spec.renderer` | Helper output exceeds 64 KiB or invalid UTF-8/NUL | Bound output and emit valid UTF-8 text | V, C |
| `spec.renderer` | Helper hangs or changes output for same settings | Remove network/time dependency; bound processing | C |
| `spec.shutdownGraceSeconds` | Outside 30–300 | Select bounded tested grace period | V, A, C |
| `spec.capabilities.restore` | True without cold backup | Enable and certify both or disable restore | V, A, C |
| `spec.podTemplate` | Raw Kubernetes object or unknown field | Remove; use only typed contract | V, A |
| Signature | Missing/untrusted key or digest mismatch | Sign wire apiVersion and canonical spec using trusted author key | V, A |
| `settings.acceptEula` | Explicit consent absent | Read terms and explicitly accept before deploying | V, C; API |
| `spec.targets[0].path` | Image modifies platform-owned file or traverses symlink | Use immutable source and writable copy; fix image layout | C |

## 6. Exceptions list (Arete item 5)

Zero rebuild means no modification, regeneration, packaging or release of any
Arcadectl binary, CRD, platform image, core test or workflow to add a game.
Authoring a definition, game-owned wrapper/helper, game image build, signature,
fixture and running the published kit is not a core change. Adding a new platform
hook, serializer, network provider, validator or storage behavior is a core
change: the abstraction has failed for that game, not an author workaround.
The following are the only planned limitations/exceptions; no blanket permission
to rebuild. Named verification tests are proposed M4 evidence, not existing
tests and not implemented here. Remove an exception only after its test shows
the ordinary contract suffices and the replacement has been reviewed.

| Named exception | Reason and author action today | M4 verification test |
| --- | --- | --- |
| Image-owned launch/config adaptation (F5/F7/F16) | No free env/args, writable targets or empty target set; ship wrapper and real 0444 source copied to game-owned writable location if necessary. No artificial config solely to pass validation; unsupported if none is useful. #383. | `TestExceptionImageLaunchAndReadonlyConfig`: image requiring writable config succeeds only with wrapper, source remains 0444 and replaced on restart. |
| Private readiness (F6) | Fixed helper with private TCP endpoint; UDP-only game without suitable TCP can omit the probe and report `readiness: unprobed` in status, or ship a certified image-local TCP health endpoint. #384. | `TestExceptionPrivateReadiness`: Factorio helper succeeds without exposing private port or diagnostics; reject UDP probe. |
| LoadBalancer provider (F9) | Cluster must provide LB ingress; no per-game provider change. Talos MetalLB active; #381 post-done. | `TestExceptionLoadBalancerRequired`: no ingress never reports Ready; same definition with ingress reaches Ready. |
| Secrets (F4) | No secret input; select non-secret configuration or game unsuitable. #382. | `TestExceptionNoSecretSettings`: reject credential declarations; verify no secret material in rendered artifacts. |
| Registry/materializer dependency (F10/F14) | Authorize repositories through the admin allowlist on supported anonymously readable registries with zero compiled-allowlist or release-workflow edits. Use the same pinned platform materializer with declared non-root UID/GID/fsGroup. Offline/private/proxy-only deployments remain deferred. #385. | `TestExceptionRegistryAndMaterializer`: unsupported registry fails closed; supported pinned artifacts start. |
| Uniform storage (F13) | Size each claim using common sufficient size/class. #387. | `TestExceptionUniformStorage`: two paths receive same size/class, independent claims retain identity. |
| Fixed platform certification internals (F11/F12) | Existing bespoke tests cannot certify arbitrary games; use generic author kit #277, not a fork of core scripts. #386. | `TestExceptionIndependentConformance`: run kit against two distinct fixtures without editing platform tests or CI. |
| Unexposed private endpoints (F15) | Private readiness only; no admin console exposure. #388. | `TestExceptionAdminEndpointNotExposed`: verify no player Service or probe diagnostic leaks private endpoint. |

**Factorio baseline guard:** C2 (#275) must preserve `PrivateExec` invoking
`/arcadectl/readiness` and 0444 persistent config targets replaced atomically on
every start, without waiting on E3 or E4-F6. The actual certified wrapper is
`ghcr.io/gobha-me/arcadectl-factorio` (each selected version pinned by digest),
with `images/factorio/secure-entrypoint.sh` suppressing upstream trace that
would expose generated RCON credentials, and `images/factorio/readiness-probe.sh`
installed at `/arcadectl/readiness`. UID/GID/fsGroup 845; `world` at `/factorio`;
`server-settings` at `/factorio/config/server-settings.json`; player UDP 34197;
private admin TCP 27015 (`rcon`) used only by the fixed readiness helper.
Map `name`, `description`, `maxPlayers`, `visibility` to the existing JSON
output semantics via the image helper (`visibility` generates nested `public`
and `lan` booleans, public remains unsupported); move the rendering behavior
into the game image, not a core conditional. Preserve explicit historical
omission/default semantics and validate the migration against golden output
and existing worlds. Cold backup and restore remain true. A bounded shutdown
budget must be certified before use; do not invent a new shutdown hook.
M4 `TestFactorioBaselineAsData` must compare old/new rendered bytes and identities,
certify private readiness, stop/start with 0444 replacement and backup/restore,
and prove no compiled adapter is necessary. Existing platform security and
credential-suppression behavior is not relaxed.

## 7. Acceptance test notes & reviewer open questions

[#278](https://github.com/gobha-me/arcadectl/issues/278) is the independent
OpenTTD acceptance game, not the walkthrough above. Use a certified non-root
image pinned by digest, player TCP and UDP 3979, TCP readiness on 3979, no
secrets, a real persistent config target with 0444 source and wrapper copy if
needed. Author must work from published docs/kit alone, record start/finish,
all artifacts and errors, install runtime definition, deploy from web UI,
connect client, configure/restart, save/stop and cold backup/restore, then
remove safely with data retention. Prove no Arcadectl source changes, rebuilds,
releases or workflow edits. Verify exact revision selection across API,
controller, installer and OpenAPI; include installer cold-check against this
previously unknown game. A2 overlapping-schema proof is independent of OpenTTD.

OpenTTD directly exercises F1/F2/F3, F5/F7 (only if wrapper needed), F8 bounded
shutdown if declared, F9 supported LoadBalancer path, F11/F12 generic kit
coverage and F16 same-port TCP/UDP and real config target. It demonstrates a
supported digest-pinned image path (F10) and existing materializer (F14), not
registry flexibility or helper-image customization. It does not exercise F4
secrets, F6 private/UDP readiness, F13 per-path sizing, F15 admin exposure,
F16 no-config or external-port remapping, nor resolve deferred F5/F7 launch or
write-policy extensions. Factorio-specific M4 proof covers the baseline guard;
OpenTTD success alone cannot establish that compatibility.

A2 conformance runs the following cases with unchanged Arcadectl binaries, CRDs,
platform images and workflows, independently of OpenTTD.

| Proposed test | Required evidence |
| --- | --- |
| `TestDefinitionRejectsEmptyTargets` (F16) | CLI and admission reject an empty target list before deployment. |
| `TestDefinitionRejectsExternalPortRemap` (F16) | CLI and raw admission reject remapping fields and the planner exposes equal Service/container ports. |
| `TestUnknownGameImageHelperWrapper` (F10/F14) | Admin authorizes a new repository on a supported registry and installs a previously unknown game with an image-owned helper and new non-root UID/GID/fsGroup. Verify isolated rendering, fixed materialization, wrapper copying into writable game config, and exact-byte cold restore. |

**Argus review decisions**

1. **Storage and removal.** Immutable cluster-scoped revisions and a single
   CAS-written index own the catalog. The tombstone and finalizer precede
   reference scans, with the durable reference commit fence in §1.
2. **Migration.** Install signed Factorio data, pin all legacy records, then
   activate the index. Rollback preserves the pins or fails closed (§1).
3. **Discovery and convergence.** Use an open static settings map and closed
   discovery-bound per-revision/version schemas without a global `oneOf`.
   Resume writes only after both watches converge across the API and
   controller (§1).
4. **Rendering and restore.** Preserve config operation identity with the
   four-part digest/settings binding and persist verified output bytes for
   exact cold-restore replay (§3).
5. **Shutdown.** Allow 30–300 seconds and default omissions, including legacy
   records, to 30. Map solely to Pod `terminationGracePeriodSeconds` without
   hooks or custom signals (§1).

**Aegis review conditions**

- S1. Require fail-closed admission, immutable revisions and evidence,
  registry/repository authorization and controller-only status writes (§1).
- S2. Isolate renderer workers and collect bounded, authenticated output with
  per-caller and global preflight concurrency limits (§3).
- S3. Rotate detached Ed25519 signing keys with a multi-key trust bundle and
  enforce key/digest revocation while preserving pinned-world safety operations (§1).
- S4. Verify non-root, symlink-safe atomic replacement of persistent `0444`
  targets (§3). A2 conformance must exercise symlink substitution in parent
  directories and at the target and verify that no write escapes the verified
  directory, alongside successful replacement under a newly declared identity.

## 8. Audit classification (F1–F16)

Source: Dec 8, 2026 architecture audit of main commit `9c8a724`. Code locations
below refer to that commit; `plan.go` and `materialize.sh` are under
`internal/platform/kube/`. The classification is about A1 scope, not a claim
that an implementation is complete. `in` = designed here; `exception` = retained
constraint with explicit evidence; `out` = separate tracked work. All rows
include the author action instead of a core patch.

| ID / audit code location | Classification / disposition | Author action |
| --- | --- | --- |
| F1 — `internal/catalog/catalog.go:12,38–40` | `in`: replace compiled registration with admitted runtime definitions. | Install signed definition. |
| F2 — `cmd/arcadectl-controller/catalog_production.go:10–12`, `cmd/arcadectl-api/main.go:143`, `internal/installengine/cold.go:37`, `api/admin/v1/openapi.go:23` | `in`: single catalog, generation and per-game schema binding. | Publish one definition; no four-binary rebuild. |
| F3 — `internal/installsafety/cold.go:167–170` | `in`: installer runtime lookup and explicit missing-definition failure. | Install exact revision before cold upgrade; repair missing reference, never skip checks. |
| F4 — `api/v1alpha1/gameserver_types.go:144–145`, `internal/games/factorio/definition.go:98–99`, `plan.go:447–467` | `out`: secret references [#382](https://github.com/gobha-me/arcadectl/issues/382). | Use non-secret mode or defer game. |
| F5 — `plan.go:447–467`, `internal/platform/game/definition.go:98–114` | `exception`: bounded launch [#383](https://github.com/gobha-me/arcadectl/issues/383). | Bake fixed launch behavior into game image. |
| F6 — `internal/platform/game/validate.go:211–213`, `plan.go:46,493–496`, `images/factorio/Dockerfile:10` | `exception`: readiness extension [#384](https://github.com/gobha-me/arcadectl/issues/384); retain baseline PrivateExec. | Use TCP or fixed private helper with private TCP endpoint; omit probe only with explicit weaker readiness. |
| F7 — `internal/platform/game/settings.go:85–87`, `materialize.sh:69–70` | `exception`: writable/nonpersistent targets [#383](https://github.com/gobha-me/arcadectl/issues/383). | Keep 0444 persistent source, game-owned writable copy when needed. |
| F8 — `internal/platform/game/definition.go:87`, `internal/games/*/definition.go` | `in`: unused GracefulShutdown; bounded `shutdownGraceSeconds` [#379](https://github.com/gobha-me/arcadectl/issues/379). | Declare and certify shutdown budget. |
| F9 — `plan.go:579`, `internal/controller/gameserver_controller.go:307,315,1023–1026` | `exception` / post-done: [#381](https://github.com/gobha-me/arcadectl/issues/381); Talos MetalLB active. | Use LoadBalancer cluster. |
| F10 — `internal/platform/image/resolver.go:77,103–107,216–220`, `plan.go` | `out`: registry flexibility [#385](https://github.com/gobha-me/arcadectl/issues/385). | Authorize repository via admin allowlist on a supported registry and use exact digests without pull credentials or compiled-allowlist/workflow edits. A2 `TestUnknownGameImageHelperWrapper`. |
| F11 — `hack/test-kind-lifecycle.sh:13–27,45–48,1001–1061`, `Makefile:89–99`, `.github/workflows/ci.yml:350,378,602–617` | `out` for interface: bespoke lifecycle tooling [#386](https://github.com/gobha-me/arcadectl/issues/386); generic conformance kit [#277](https://github.com/gobha-me/arcadectl/issues/277) `in`. | Supply game-specific fixtures to kit, no core test fork. |
| F12 — `hack/verify-runtime-assets.sh:10–14,40–41,98–105,137`, `hack/kind-recovery-scenarios.sh:85,251`, `hack/kind-recovery-cleanup-proof.sh:89,106,132`, `hack/kind-recovery-storage-fault.sh:178` | `out` for interface: asset/recovery tooling [#386](https://github.com/gobha-me/arcadectl/issues/386); #277 kit `in`. | Provide digest/provenance, certified UID and data assertions to kit. |
| F13 — `api/v1alpha1/gameserver_types.go:113–116` | `out`: per-path storage [#387](https://github.com/gobha-me/arcadectl/issues/387). | Use common size/class sufficient for largest path. |
| F14 — `plan.go:47,472–475` | `out`: configurable platform materializer image [#385](https://github.com/gobha-me/arcadectl/issues/385). | Use the fixed materializer with declared non-root UID/GID/fsGroup. Game-owned `imageHelper` renders only. A2 `TestUnknownGameImageHelperWrapper`. |
| F15 — `plan.go:410–412,559–561`, `internal/platform/game/definition.go:22–24` | `exception`: unused admin endpoints [#388](https://github.com/gobha-me/arcadectl/issues/388); recommend removing unused admin exposure declarations unless a Done-path need is shown. Preserve private readiness metadata for Factorio (can migrate admin scope to internal only if equivalent). | Do not expose admin console; use only private readiness metadata needed by baseline. |
| F16 — `internal/platform/game/settings.go:60–62`, `plan.go:562–567` | `exception`: mandatory config target [#383](https://github.com/gobha-me/arcadectl/issues/383), external port remapping deferred with #381. | Declare a real config target and equal Service/container ports. A2 `TestDefinitionRejectsEmptyTargets` and `TestDefinitionRejectsExternalPortRemap`. |

The interface is complete for review, not approved for implementation. Record
Arete's approval and Atlas's sign-off on #272 before A2–A4 start.

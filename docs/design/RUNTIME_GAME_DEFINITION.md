# Runtime GameDefinition interface — A1 design

## 1. Summary and safety contract

**Status:** proposed, design only ([#272](https://github.com/gobha-me/arcadectl/issues/272)).
A2–A4 (#273–#275) remain blocked until Arete's approval of this design and
Atlas's sign-off are both recorded on #272. No implementation is authorized by
this document. This is the versioned extension contract for #30 and the Done
requirement that an author can deploy a new third-party game in less than one
working day, using documentation alone, without changing or rebuilding Arcadectl.

**Decision:** install an immutable, cluster-scoped `GameDefinition` CRD revision
from a portable, signed YAML manifest. YAML is the authoring/distribution format;
the admitted CRD is the runtime source of truth. A file-only catalog would require
coordinated distribution, mounts and reloads across four consumers and cannot
atomically fence new writes against a changed catalog. A CRD provides shared
identity, watch, schema admission, RBAC and status. Do not permit arbitrary
Kubernetes resource bundles as game definitions; the installer owns the CRD and
all platform infrastructure. No external registry service is needed.

Today `internal/catalog/catalog.go` compiles `factorio.Definition()` into the
catalog; `internal/platform/game/definition.go` contains a Go `SettingsRenderer`
function pointer, and `settings.go` validates its output. Replace the registration
and function pointer with the following bounded data contract. The existing
[architecture extension test](../ARCHITECTURE.md#extension-test) and data
ownership, backup, restore and destruction fences are unchanged.

### Proposed v1alpha1 shape

All names and commands in this document are proposed interface spellings, not
features available today. The author-facing schema is published with the tooling.
Unknown fields, duplicate keys, unsupported versions and implicit coercion are
rejected. No arbitrary JSON extensions or executable module references.

| Field under `spec` | Contract |
| --- | --- |
| `id`, `revision`, `displayName` | DNS label game ID, positive immutable integer revision, readable name (1–80 characters). Object name `<id>-r<revision>`. |
| `versions` | Nonempty bounded list of distinct game-version labels, each with an exact OCI image reference `repository@sha256:<64 hex>`; no tags at execution, no operator-selected repository. |
| `identity` | Positive numeric UID, GID and fsGroup; same certified identity for the image and materializer; never root. |
| `endpoints` | Unique named TCP/UDP ports 1–65535, scopes `player`, `admin`, `internal`; at least one player endpoint. Only player endpoints exposed, on identical Service and container ports. |
| `readiness` | `TCP` with named player TCP endpoint; `PrivateExec` with named private TCP endpoint; optional omission as today (not evidence of application readiness). |
| `persistentPaths` | Nonempty list of named clean absolute non-root container directories, pairwise nonoverlapping, backed by independent retained claims. No host paths. |
| `targets` | Nonempty list of named files nested strictly inside persistent roots; no overlapping targets; one fixed mode `0444`, replace every start. |
| `settings` | Closed, bounded field descriptors (§4), compiled to the selected game's JSON Schema. |
| `renderer` | Exactly one of `declarative` or `imageHelper` (§3), no user-supplied commands. |
| `capabilities` | `coldBackup`, `restore` booleans (restore requires backup). Must be demonstrated where true. |
| `shutdownGraceSeconds` | Integer 30–300, default 30; maps only to Pod termination grace, no hook or custom signal. Replaces the unused `GracefulShutdown` boolean; #379 tracks implementation. |

Platform limits proposed for v1alpha1: 256 KiB canonical definition, 32 versions,
16 endpoints, 8 persistent roots, 16 targets, 64 settings fields; total rendered
output at most 64 KiB. Reject oversized input before parsing or rendering. Names
are stable identifiers, not editable labels. Canonicalize and hash the spec,
including all image digests and field constraints; a detached release signature
binds the canonical digest to an administrator-configured trusted author key.
The signature and certification evidence accompany installation; neither supplies
new executable authority. Admission independently verifies signature and schema;
status records admitted digest, certification and active/inactive state, writable
only by the catalog controller. The admin activates a revision through the
installer/API, never by editing status directly.

### Install, upgrade, remove and consistency

- Author publishes manifest, signature, image(s) and conformance report (#277).
  Admin runs `arcadectl definition validate`, then `definition install FILE`
  through the authenticated administrative boundary. Validation is local and
  server-side; installation is idempotent by canonical digest. A different spec
  at the same ID/revision is a conflict. An admitted but inactive revision cannot
  be selected for new deployments. Only the dedicated installer/catalog authority
  may create definitions or activate them; ordinary server operators cannot.
- Activate a revision by compare-and-swap on the single game-ID active pointer
  (platform-managed catalog index), after both API and controller have observed
  and validated the immutable revision. Publish a monotonically increasing
  catalog generation. A new create binds exact definition UID, canonical digest,
  revision and image digest; admission rechecks the active pointer/generation.
  Stale clients receive a conflict and refresh. No fallback to another revision.
- Upgrade means install a new immutable revision, certify it, then activate it
  for new servers. Existing servers, backups, restores and retained worlds keep
  exact revision and digest references. A server upgrade is an explicit admin
  operation, checks target schema/settings and path/identity compatibility, and
  uses existing cold-operation fences; incompatible changes need a separately
  supported data migration, not an implicit rewrite. Rollback selects a retained
  certified revision explicitly; it cannot reverse a game-world format upgrade.
- Deactivate blocks new creates but preserves reads, stop, backup, restore and
  decommission of pinned worlds. Remove only inactive, unreferenced revisions
  after checking all live servers, operations and retained/backup identities;
  serialize reference creation against removal and use finalizers. Retain the
  revision if reference completeness cannot be proven. Removal never deletes
  PVCs, backups or images. Definition removal is not world destruction.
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
| OpenAPI generator | Read the same admitted snapshot from cluster (or a verified exported snapshot for offline builds); emit generation and stable per-revision schema identifiers. No compiled catalog or mandatory regeneration/release on install. Static route schema permits a closed settings object interpreted by selected-game schema; discovery is authoritative. |
| Installer | Read/verify the cluster catalog before cold-world checks, not its own compiled list. Bootstrap the signed Factorio definition as data; migrate existing references explicitly before dropping built-ins. On upgrade, preserve catalog resources and pinned revisions; read exact versions from live state. For F3 unknown-game handling, distinguish an installed third-party revision (normal cold checks) from a missing/invalid/unreadable revision (report game, object and missing digest, refuse unsafe migration). Read-only inspection and safe stop remain available, not a blanket refusal merely because game ID was absent at build time. Never infer paths or skip cold checks. |

If caches disagree, readiness of the catalog generation is withheld and writes
retry after refresh; no distributed atomic cache update is assumed. Admission
checks immutable identity, active pointer and revision references authoritatively.
Exported snapshots are signed and carry generation, not an alternate installed
catalog. Two games may have identical settings shapes: a global `oneOf` is
incorrect (both branches match). Discovery binds schema by game/revision/version;
create uses selected game, configure uses existing server's pinned game, never a
caller-supplied game switch. OpenAPI describes this binding and exposes named
schemas without a global exclusivity constraint. A2 must prove this with two
fixtures having overlapping schemas and valid selected-game writes; diagnostic
stored responses (#326) remain distinct from write schemas, and discovery is
version-bound (#188).

### Fixed safety boundary

- Readiness is TCP-only or fixed in-image `PrivateExec` at
  `/arcadectl/readiness`; no manifest-supplied probe command, HTTP or UDP probe.
  A private helper emits no endpoint/credential details. No-probe readiness
  cannot be represented as a successful application-level probe.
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
- Admin-only install/activation/removal, signed artifact verification, digest
  allowlisting and conformance, with audit trail of actor and revision. Signing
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
artifact distribution, signing key/trust configured, normal container tooling,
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
world settings are replaced from current desired state on the next start.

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
No execution in API/controller processes. The platform runs the helper in an
isolated disposable rendering worker using the selected image digest and declared
non-root identity, with only bounded settings input, no world/PVC, Secret,
service-account token, host access or network (including DNS), read-only root
filesystem and limited scratch, resources and execution time. Proposed limits:
10 seconds execution, 128 MiB memory, one CPU, 256 KiB envelope and 64 KiB total
decoded files. Fail closed on timeout, output overflow, unexpected exit, extra
keys, malformed byte content or inability to establish isolation. Dedicated
worker admission and output collection must not grant game images platform
credentials or let them create Jobs; Argus/Aegis must settle the worker protocol
before implementation. Never consume unrestricted pod logs as trusted results.

Rendering is invoked by preflight validation for both create and configure,
and by reconciliation before starting if no verified result exists. Bind
validated output to revision digest, image digest and canonical settings hash;
store only platform-validated non-secret output and its digest. Controller
verifies the binding and independently enforces destination/size constraints;
no accepted helper error can trigger a restart or mutate existing data. Require
identical output for identical inputs; conformance runs repeated renderings and
checks the existing stable settings digest semantics. Nondeterminism is a
certification failure. Both renderer paths retain the current exact-target and
0444 atomic materialization contract.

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
badges. Validate on input/blur, show rule and fix next to the field, focus first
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
| `spec.renderer` | Helper output exceeds 64 KiB or invalid UTF-8/NUL | Bound output and emit valid UTF-8 text | V, C |
| `spec.renderer` | Helper hangs or changes output for same settings | Remove network/time dependency; bound processing | C |
| `spec.shutdownGraceSeconds` | Outside 30–300 | Select bounded tested grace period | V, A, C |
| `spec.capabilities.restore` | True without cold backup | Enable and certify both or disable restore | V, A, C |
| `spec.podTemplate` | Raw Kubernetes object or unknown field | Remove; use only typed contract | V, A |
| Signature | Missing/untrusted key or digest mismatch | Sign exact spec using trusted author key | V, A |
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
| Private readiness (F6) | Fixed helper with private TCP endpoint; UDP-only game without suitable TCP can omit probe, with weaker readiness evidence, or ship a certified image-local TCP health endpoint. #384. | `TestExceptionPrivateReadiness`: Factorio helper succeeds without exposing private port or diagnostics; reject UDP probe. |
| LoadBalancer provider (F9) | Cluster must provide LB ingress; no per-game provider change. Talos MetalLB active; #381 post-done. | `TestExceptionLoadBalancerRequired`: no ingress never reports Ready; same definition with ingress reaches Ready. |
| Secrets (F4) | No secret input; select non-secret configuration or game unsuitable. #382. | `TestExceptionNoSecretSettings`: reject credential declarations; verify no secret material in rendered artifacts. |
| Registry/materializer dependency (F10/F14) | Use supported anonymously readable registry and existing pinned materializer image; offline/private/proxy-only deployments deferred. #385. | `TestExceptionRegistryAndMaterializer`: unsupported registry fails closed; supported pinned artifacts start. |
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

Questions for **Argus (architecture)**:
- Is immutable cluster-scoped revision plus active index the right storage
  model; what exact transactional reference/removal fence avoids races with
  backup and retained-world references?
- What migration plan pins all legacy world/operation identities before
  built-ins disappear, including stopped servers and retained backups?
- How should A2 serve generation-bound discovery and OpenAPI snapshots without
  incorrect global oneOf, and how should readiness publication converge across
  watches during rolling upgrades?
- Is the renderer worker protocol and stable digest binding compatible with
  cold backup/restore and existing configuration operation identity?
- What bounded shutdown range and compatibility defaults best preserve clean stop?

Questions for **Aegis (safety)**:
- Which trust-root rotation, signature format and revocation procedure preserve
  existing safe stop/read while blocking newly untrusted execution?
- Can renderer worker isolation, admission and authenticated bounded result
  collection be enforced without giving untrusted images network, credentials,
  PVC access or mutation privileges, including timeout and log handling?
- How are target path symlink/rename races, 0444 replacement and certified
  non-root behavior tested without weakening retained-volume ownership?
- Confirm that private TCP readiness helper contract and negative leak tests
  suffice for Factorio; should missing probe be explicitly surfaced in status?
- Confirm admin-only installation, admission preconditions, no secrets and
  LoadBalancer scope preserve the existing boundary; review any proposed
  boundary change with Atlas before implementation.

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
| F10 — `internal/platform/image/resolver.go:77,103–107,216–220`, `plan.go` | `out`: registry flexibility [#385](https://github.com/gobha-me/arcadectl/issues/385). | Use supported registry and exact digests; no pull credentials. |
| F11 — `hack/test-kind-lifecycle.sh:13–27,45–48,1001–1061`, `Makefile:89–99`, `.github/workflows/ci.yml:350,378,602–617` | `out` for interface: bespoke lifecycle tooling [#386](https://github.com/gobha-me/arcadectl/issues/386); generic conformance kit [#277](https://github.com/gobha-me/arcadectl/issues/277) `in`. | Supply game-specific fixtures to kit, no core test fork. |
| F12 — `hack/verify-runtime-assets.sh:10–14,40–41,98–105,137`, `hack/kind-recovery-scenarios.sh:85,251`, `hack/kind-recovery-cleanup-proof.sh:89,106,132`, `hack/kind-recovery-storage-fault.sh:178` | `out` for interface: asset/recovery tooling [#386](https://github.com/gobha-me/arcadectl/issues/386); #277 kit `in`. | Provide digest/provenance, certified UID and data assertions to kit. |
| F13 — `api/v1alpha1/gameserver_types.go:113–116` | `out`: per-path storage [#387](https://github.com/gobha-me/arcadectl/issues/387). | Use common size/class sufficient for largest path. |
| F14 — `plan.go:47,472–475` | `out`: configurable helper image [#385](https://github.com/gobha-me/arcadectl/issues/385). | Run where pinned platform materializer is available. |
| F15 — `plan.go:410–412,559–561`, `internal/platform/game/definition.go:22–24` | `exception`: unused admin endpoints [#388](https://github.com/gobha-me/arcadectl/issues/388); recommend removing unused admin exposure declarations unless a Done-path need is shown. Preserve private readiness metadata for Factorio (can migrate admin scope to internal only if equivalent). | Do not expose admin console; use only private readiness metadata needed by baseline. |
| F16 — `internal/platform/game/settings.go:60–62`, `plan.go:562–567` | `exception`: mandatory config target [#383](https://github.com/gobha-me/arcadectl/issues/383), external port remapping deferred with #381. | Declare a real config target and equal Service/container ports; separate LB addresses for separate servers. |

The interface is complete for review, not approved for implementation. Record
Arete's approval and Atlas's sign-off on #272 before A2–A4 start.

# Arcadectl v2 architecture

## Product boundary

Arcadectl is a game-server platform. Factorio is the first certified adapter,
not a special case in the platform core.

The initial deployment profile is one administrator, one Kubernetes cluster,
and one installed game adapter. That is a delivery boundary, not a permanent
single-game or single-tenant domain assumption.

## Components

The runtime contains three binaries in one Go module:

1. `arcadectl`, a CLI that calls the authenticated API.
2. `arcadectl-api`, the validation, authorization, and operation boundary.
3. `arcadectl-controller`, the Kubernetes reconciler and sole normal mutator
   of workloads, networking, and persistent storage.

Kubernetes custom resources hold desired and observed state. The API service
account may mutate Arcadectl resources but cannot directly mutate workloads.
The controller may reconcile approved resources but does not manage users or
accept public requests.

The implemented Kubernetes boundary is the `GameServer` API, a pure resource
planner, and the controller process. It creates independent claims for
adapter-declared persistent paths and never gives those claims a `GameServer`
owner reference. The generated controller role deliberately omits PVC deletion.
Each world has a durable data identity. Reattachment requires a complete set of
exact local PVC name-and-UID references; labels are discovery evidence, not
authority. The controller rechecks those identities before creating runtime
resources. Because Pods ultimately select PVCs by name, principals allowed to
replace managed PVCs are outside the ordinary-user trust boundary and require
separate admission enforcement.
Durable `GameBackup` and `GameRestore` APIs pin exact namespaced identities and
define retry-safe operation state. Cold backup and isolated restore use bounded
Jobs, exact per-stage RBAC, suspended Jobs with admitted-Pod scheduling gates,
and data-identity Leases whose atomic Pod-UID execution claims prevent
overlapping workers from sharing credentials. The controller removes a Pod
gate only after the admitted executable shape exactly matches the stored Job
template. Separate namespace-bound, fail-closed admission policies protect
backup and restore workers. Restore preflight has repository-only authority;
populate can mount only candidates, after a cold target fence and exact-claim
authorization. The authenticated API and CLI implement the single-admin
control plane; hosted multi-user identity and the browser UI remain deferred.
The future UI uses the same server-side API validation and authorization, not
direct operator or Kubernetes access. See [ADMIN_API.md](ADMIN_API.md) and
[CLI.md](CLI.md).

## Game adapter contract

A game definition supplies only constrained data:

- stable identity and display metadata;
- an image repository whose selected version is resolved to a digest;
- named TCP or UDP endpoints with player, administrator, or internal scope;
- persistent paths included in cold backup and restore;
- an optional named TCP readiness endpoint using one of two fixed platform
  modes: a player-scoped TCP probe or a certified image-local private helper;
- a bounded JSON settings schema and a renderer that can supply bytes only for
  statically declared configuration targets;
- a certified non-root UID, GID, and filesystem group for the selected image;
- configuration target paths nested below declared persistent roots; and
- cold backup and restore capabilities plus an optional
  [shutdown grace period](ADDING_A_GAME.md#shutdown-grace-period).

For portability across Linux filesystems, definition validation limits each
directory name and the final filename in a configuration target path to
255 bytes. Multibyte UTF-8 characters count by their encoded size.

For adapters that support cold backup or restore, each persistent mount path
must fit within 256 Unicode code points, including slashes. The backup snapshot
stores the full path in `DataPathIdentity.mountPath` for exact restore matching.

Before catalog registration, `game.Definition.Validate` checks the 64 KiB
settings schema limit, object type and forbidden keywords, then compiles the
schema. For example, `"required":"name"` produces a `compile settings schema`
definition error because `required` expects an array of strings. The catalog
reports the game ID and rejects registration before API discovery. The planner
uses the same compiled schema to validate each server's settings.

A definition can declare at most 16 player endpoints so authenticated status
can report every player endpoint within the API and client limits.
Administrator and internal endpoints do not count toward this limit.

A definition can declare at most 16 persistent paths. Retained-data identity
must record a claim for every path, and backup snapshots must include every
path. Both contracts allow at most 16 entries.

Persistent path names must be unique within a definition. The platform reserves
`arcadectl-configuration` for its configuration volume, so adapters cannot use
that name for a persistent path.

Definitions cannot contain arbitrary containers, shell commands, host paths,
privileged security contexts, raw Kubernetes objects, or inline secrets.
They also cannot choose an exec probe command: private readiness always invokes
the fixed `/arcadectl/readiness` image helper, whose implementation is reviewed
with the certified image and emits no endpoint details.
The settings hook is deliberately narrower than a template or pod hook: it
cannot select paths, expose secrets, or influence containers. Future
game-specific hooks require a separately reviewed typed contract; they will not
be smuggled in as shell fragments.

The core operates only on these generic concepts. Production core packages
live below `internal/platform` and must not contain Factorio paths, ports, RCON
assumptions, image names, or save semantics.

## Slice-one decisions

- Factorio is the first certified adapter.
- A TCP-only synthetic adapter with a different data path is the conformance
  counterexample.
- LoadBalancer Services are the first supported player-network provider.
- Traefik port allocation and NodePort are deferred providers.
- Backups are cold backups: stop cleanly, copy every declared persistent path
  with a Restic-compatible worker, verify, and then optionally restart.
- The first automated backup target is S3-compatible object storage; isolated
  tests use a digest-pinned MinIO and the real Restic binary.
- Images are launched by digest. Mutable tags may be user-facing version
  selectors but are resolved before mutation.
- The initial API uses a generated administrator bearer token stored in a
  Kubernetes Secret. Authentication is behind an interface so OIDC and hosted
  control planes can replace it without changing adapters or reconciliation.

## Lifecycle and data semantics

`stop`, `restart`, `update`, controller redeployment, and API unavailability do
not delete persistent data. Decommissioning deletes the server record and
removes its owned compute and networking while independently retaining data.
A replacement must deliberately select that retained world by its complete
data identity and exact claim UIDs; automatic same-name adoption is forbidden.
Stopped intent removes controlled runtime before validating retained storage,
so data corruption or disappearance cannot prevent deactivation. Runtime
absence remains explicit even when storage then fails, allowing an
administrator to correct a bad exact reference by deleting and recreating the
stopped `GameServer`, without briefly restarting compute. Restore uses a
separate typed controller operation to select verified candidate data; ordinary
reattachment rules are not weakened.

Validated non-secret settings are rendered into an owned ConfigMap. A pinned,
non-root init container mounts that ConfigMap read-only and atomically
materializes its individual files at adapter-declared paths on retained
storage. This avoids the root-owned parent directory that Kubernetes creates
for a nested ConfigMap `subPath`, while keeping the game container and init
container at the adapter's certified runtime identity. A deterministic content
hash on the pod template triggers recreate-strategy replacement when settings
change. The ConfigMap is disposable runtime state and is removed on stop; the
materialized non-secret file remains with retained storage and is atomically
overwritten from the desired GameServer settings on the next start.

The certified Factorio runtime is a thin derivative of a digest-pinned
`factoriotools/factorio` image. Its wrapper suppresses only the upstream Bash
trace stream, which would otherwise expand the generated RCON password into
container logs; Factorio's normal stdout and stderr remain available. Its
silent, fixed readiness helper checks RCON only inside the container, so the
administrator port and probe diagnostics never enter the Pod spec or Events.

`GameDestroy` is a different operation under a dedicated controller identity
with PVC-delete permission. It requires the exact original server and world
claim identities, a short-lived preview echo, and fresh repository verification
of a successful leave-stopped backup by default. A distinct destroy-admin
identity and recorded reason are required for an unsafe no-backup exception.
The ordinary controller never gains PVC-delete permission. See
[DESTROY.md](DESTROY.md) for the trusted-namespace boundary and partial-failure
journal.

Restore targets newly provisioned retained claims before it changes the active
server reference. Candidate/previous/backup-source backing-volume checks are
currently certified only for CSI PVs with a driver and volume handle. A failed
restore cannot partially overwrite the previous world; unresolved rollback
holds its leases for operator inspection. The first restore end-to-end cluster
proof has been completed for a real Factorio world on isolated CSI storage.
The complete identity, idempotency, cancellation, retention, and state-machine
contract is documented in [BACKUP_RESTORE.md](BACKUP_RESTORE.md).

### Stopped-save evidence for #449 D1

The offline stopped-save observer covers one retained filesystem PVC and its
original CSI PV. It verifies the stopped GameServer generation, original PVC
name and UID, exact bidirectional PVC/PV binding, PV name and UID, CSI driver
and volume handle, and the original holder, UID and acquisition fence of the
non-expiring data-operation Lease. The observer checks the GameServer and Lease
again after collecting evidence. The grant must stay held through the save
effect and be revalidated for each observation, including retries.

- The controller uses its uncached reads for the namespace Deployment, Job,
  ReplicaSet and Pod checks. A caller with existing read authorization must
  supply fresh, complete, unfiltered lists of CronJobs, StatefulSets, DaemonSets
  and ReplicationControllers for that same namespace and API server. A matching
  Pod or template blocks even when read-only, terminal, terminating, suspended
  or scaled to zero. This includes CronJob Job templates and generated
  StatefulSet claim names, regardless of the current ordinal range. A
  ReplicationController with an unavailable template blocks. A generic
  ephemeral volume can reuse only its own Pod-owned PVC. The retained PVC must
  be ownerless, so it cannot be that PVC.
- The caller must read the exact, live cluster-scoped `CSIDriver` with explicit
  `spec.attachRequired: true` and verify that the actual Kubernetes CSI path
  requires VolumeAttachments for the original PV, including any prior use.
  Verify continuity of that path and normal external-attacher cleanup. Driver
  names, current driver settings alone and an empty attachment list cannot
  establish that history.
  The controller checks the complete cluster attachment list and the exact
  named PVs referenced by it for surviving intent, including aliases of the
  same driver and volume handle. Any matching attachment object blocks,
  regardless of status. Missing or uncomparable attachment sources block.
- The trusted caller must keep the exact grant exclusive throughout the
  operation. The boundary must exclude new or changing producers, competing
  data operations, storage rebinding and new mounts while evidence is gathered
  and used. Namespace reads cover the listed built-ins and their direct PVC
  references. The caller must also rule out any other route to a consumer or
  the backing volume, including custom controllers, admission rewriting,
  cross-namespace backing aliases, orphaned node or out-of-band mounts and
  attachment removal that bypassed CSI cleanup. A Lease and separate API reads
  cannot supply this exclusion on their own.

The installed controller's standing access does not provide the supplemental
producer and CSI driver reads. `StoppedSaveObserverWithEvidence` requests those
reads anew under the same trusted grant on every observation. Missing, denied,
partial or mismatched evidence leaves the save unconfirmed, as does the
controller-only observer. A path with `AttachRequired` false or unknown remains
unsupported by this slice. It would need authoritative node or storage evidence
of release under the same boundary before it could be supported. D1 contains no
production evidence provider or production acceptance.

## Extension test

Every adapter runs the shared conformance suite. A second real game is accepted
only when it can be implemented without changing the core lifecycle controller.
If the core must change, the missing platform capability is designed and tested
generically before the adapter is added.

# Signed installation package development

The offline package command builds and verifies versioned installation bytes.
The integrated installer and its mandatory native lifecycle CI are implemented
under issue #27. Compilation, focused race tests and static review do not replace
the complete exact-commit CI run: native certification remains pending until all
required gates pass for that commit. This is not a released package or a
declaration of production-supported Kubernetes profiles.

## Compatibility declarations and certification boundary

The signed `manifest.json` contains the exact source SHA/epoch, controller/API
image digests, renderer/package versions, Kubernetes profiles, prerequisites,
CRD contracts and supported predecessor. These are authenticated declarations,
not proof that a cluster satisfies them or that a release has been published.

| Declared Kubernetes profile | Mandatory executable lifecycle cases | Mandatory full admission cases |
| --- | --- | --- |
| 1.35.8 | Current fresh install and retaining uninstall | Cold and warm |
| 1.37.0 | Current fresh install and retaining uninstall; pinned predecessor install, upgrade, rollback and retaining uninstall | Cold and warm |

The 1.35.8 version guard also recognizes the exact observed Captain RKE2 build:
`gitVersion=v1.35.8+rke2r1`,
`gitCommit=1c2e10a409eb1b03f2f28f401ce935312e20d9fb`, and
`platform=linux/amd64`. This RKE2 allowance refuses other vendor suffixes,
RKE2 revisions, commits, platforms and patches; suffixes are not stripped. The
signed profile's base Kubernetes version and Pod Security version remain
`1.35.8` and `v1.35`.
This is a closed compatibility declaration, not distribution/source
authentication or an RKE2 certification. Major/minor, effective-version, strict
field, baseline, authorization and full native admission checks still apply.
Passing the Kind jobs does not prove Captain: its approved isolated lifecycle
must be separately exercised and reviewed before declaring that target ready.

The supported predecessor is the exact source identified below, only on 1.37.0.
The supported transition changes no CRD schema/storage version and uses `None`
conversion. Neither a profile declaration nor a passing component test certifies
that transition. Certification requires all native cases, race/static checks,
and the separate real Factorio lifecycle/recovery gates for the exact candidate;
after merge, required CI must also pass for the exact main SHA. Storage/network
prerequisites remain explicit and are not provisioned by the installer.

Every CI checkout explicitly selects the PR head SHA or the exact main push SHA.
A generated PR merge commit can have the same tree but a different source SHA
and commit epoch; its image/package provenance is not exact-head certification.
The binary job retains full history for the declared predecessor source.

The native harness signs with a temporary test-only key and uses a disposable
registry. Its packages are not release artifacts and its trust key is not a
release trust identity. Release supply-chain work (#39) and the release go/no-go
gate (#41) must establish actual artifact publication and production support.

### Current development evidence

The earlier candidate `7ab6d0c3a86471f6281bf5cac3697f6ae913eac3`
completed [CI run 38611717440](https://github.com/gobha-me/arcadectl/actions/runs/38611717440)
with 51 successful jobs and two failures. Its signed current-package fresh
install and retaining uninstall passed on both declared profiles. The pinned
historical profile-137 transition refused when the current upgrade command
reached its unchanged two-hour deadline; rollback and uninstall were not invoked
in that failed journey. The aggregate required gate also failed. This is not an
additional Go test failure or evidence identifying the failed upgrade operand.

Later local allocation reductions and numeric CPU-parser refusal diagnostics
do not inherit those native results or establish a timeout cure. Every new
candidate still requires the complete exact-source CI run, followed by exact-main
CI after merge. Issue #27 and production certification remain incomplete.

### Installation-identity protection under development

PR #62 is not merge-ready. Native review reproduced an ordinary controller
launching a workload under a privileged installation identity. The separately
signed, non-rollback security baseline and its lifecycle enforcement are
implemented; offline artifact verification or an individual passing test does
not certify the production runtime boundary. The closed production lifecycle
now wires the complete live/retired verifier to runtime effects and the distinct
nonexecuting prerequisite protocol. Full exact-commit native certification
remains required. Historical records require the separate explicit enrollment
path described below; readability alone never authorizes their mutation.

The private baseline proof checks the CEL maintenance permission with explicit
API version `*`, matching both declared Kubernetes profiles. It also checks a
fixed thirteen-row wildcard-authorization catalog for all four reserved
installation accounts, the controller-manager and eight producer identities
under each original software actor, between unchanged original
access and policy observations. These nonpersistent reviews mint no account,
token or permission and add no mutation or producer-impersonation route.

These reviews must not be described as universal impersonation containment.
The native impersonation filter uses an empty authorization version, whereas
both supported access-review handlers normalize an empty version to `*`.
Changing the review's version to empty therefore cannot prove that separate
header decision. The native catalog tests currently certify RBAC/wildcard
decisions, not arbitrary version- or credential-sensitive external authorizers.
As elsewhere in the architecture, the cluster administrator and Kubernetes
control plane are trusted; this does not exempt a compromised ordinary
controller from the required namespace, identity and workload protections.
The development enforcement model relies on native Kubernetes RBAC for these
identity decisions; the finite review catalog is not an attestation of an
arbitrary external authorizer or a guarantee against future administrator
changes. No additional actor credentials are required by that model.

The template, ReplicaSet and Pod producer policies allow the exact native
`system:serviceaccount:kube-system:generic-garbage-collector` to DELETE, or to
UPDATE with non-null old/new objects and the **whole executable spec unchanged**.
The Pod allowance is limited to the root resource, not executable subresources.
The identity family separately permits that same root-resource behavior for
Services only, with the whole Service spec unchanged. ServiceAccounts, Roles
and RoleBindings do not acquire GC producer authority.
This accommodates the resource-version-preconditioned foreground-finalizer
[MergePatch used by Kubernetes GC](https://github.com/kubernetes/kubernetes/blob/v1.37.0/pkg/controller/garbagecollector/operations.go#L95-L133),
which admission evaluates as UPDATE. It deliberately permits metadata-only
updates by this already trusted native principal, not only finalizer removal;
it is not an original-UID or installer-WAL authorization proof. It does not
grant CREATE, scaling, selector/template/spec changes, username-prefix exemptions
or ordinary/runtime-actor access, and adds no CronJob/Scale/PVC authority. Existing complete
metadata, owner-chain, UID/RV, receipt and stability proofs remain mandatory.
The Pod family additionally permits only root DELETE completion by the exact
`system:node:` identity for the old Pod's nonempty assigned node, with the
`system:nodes` group, an existing deletion timestamp and terminal `Succeeded`
or `Failed` API phase. Mirror Pods (including an empty mirror annotation) are
excluded. This cannot initiate deletion of a live Pod or authorize CREATE,
UPDATE, executable subresources or other resource families. Terminal API phase
is not an independent attestation that a compromised node finished termination;
native control-plane/node identities are trusted, while actual lifecycle proofs
still require full original-resource absence and retain their UID/RV fences.
Authenticated API-only tests cover native foreground-finalizer PATCH/absence
and negatively attributed boundary controls on both profiles. They contain no
controller-manager/kubelet. A separate disposable Kubernetes 1.37 component gate
requires actual native Deployment/ReplicaSet/scheduling-gated Pod and Service
foreground GC, exact policy denials for unauthorized/spec-changing probes, and
zero native policy typechecking warnings. Its mandatory sequential node case
also starts an inert digest-pinned pause Pod on the actual owned node and requires
the original foreground chain to disappear without manual finalizer removal or
force deletion. Authenticated API-only controls on both profiles independently
cover exact node identity/group, terminal/deleting prerequisites, mirror and
wrong-UID refusals, and no CREATE/UPDATE/subresource/other-family authority.
Only the two mirror-key predicate controls use an additional API-only namespace
containing the authenticated standalone baseline: historical worker gates fail
closed when a valid mirror Pod omits `serviceAccountName`. Those controls do not
claim mirror compatibility with historical runtime policies. All regular node
controls and the real native foreground gate retain combined-policy coverage.
It creates no Secret, world or PVC and
does not replace the separate signed-binary retaining lifecycle gates.

The private dry-run transport also has finite, negatively attributed identity
CREATE/DELETE and ordinary-controller Service UPDATE/PATCH and Deployment
PATCH routes. PATCH bytes are internally constructed metadata-only merge
patches bound to observed UID/resource version; arbitrary caller patches,
persistent writes, token minting and RBAC escalation have no mutation route.
Both capture layers pin the exact per-operation content type and request body.
These primitives alone are not effective runtime certification.

The original-parent reader covers the API and both software controllers without
requiring Ready. It binds complete executable observations to the original
Namespace/journal revision and distinguishes absent pre-CREATE state, protected
CREATE acknowledgement, signed before/after UPDATE, and authorized original
foreground DELETE. Unknown CREATE responses without a protected original UID
acknowledgement remain unresolved; a public nonce is not adopted as ownership.
This reader does not itself classify descendants, establish coldness, complete
garbage collection, or authorize a runtime effect. The complete guard must
close whole executable/parent/access/policy evidence and protected receipt file
identity/durability after its last remote observation.

Before its full recovery proof, the closed lifecycle additionally prepares both
software-controller Deployments (`arcadectl-controller` and
`arcadectl-destroy-controller`) after their exact original successful CREATE or
UPDATE acknowledgement. The private purpose binds the original snapshot,
actual intent CAS, key, signed template and digest. Availability must precede
the unchanged five-second whole-executable quiet interval, within the existing
five-minute observation budget. This is read-only preparation, not effect or
settlement authority. Generic Apply still accepts quiet non-Ready parents;
lost responses and public recovery cannot reconstruct the purpose. Any later
whole-object drift still refuses the full proof rather than being retried or
ignored. Native lifecycle certification remains mandatory.

Each original signed runtime-access witness still reads its frozen recorded
catalog in eight fixed, balanced serial lanes of named GETs. Baseline
configuration instead joins two fresh, fixed-kind LIST readers: policies and
bindings. The fixed part-of and security-baseline labels are only transport
filters, not namespace selection, ownership or signed membership. Other
matching installations cannot fill a missing original member; their object
bodies are not retained. The authenticated contract must still supply exactly
six original policies and six bindings, with full UID/template/health checks.

Each LIST starts with resourceVersion absent (most recent, never `0`) and drains
all pages, including pages after every expected member was found. Each kind
must retain its own nonempty collection resource version across pages; versions
are not compared across kinds. Limits are 128 requested items per page,
32 pages, 1000 total items and 4 MiB aggregate raw response bytes per kind,
2048-byte continuation tokens, and the existing 1 MiB/depth-64/200000-token
response limits. Unknown or ambiguous JSON, wrong types, repeated/cyclic
tokens, expired snapshots, permission refusal, changing collection versions or
incomplete membership fail closed without a named-GET fallback.

Both complete uncached passes and all original Namespace/journal/file fences
remain, and passes must agree on each original object's UID/resource version.
Every refusal cancels and joins both readers, including a canceled body reader,
before return or any closing fence. Lists never use the named-public reply memo
or body pool. No runtime-access witness, SSAR, behavioral probe, effect, outer
fence, QPS policy or deadline is removed or relaxed. The installer now requires
existing LIST permission for these two cluster-scoped kinds; named GET-only
credentials fail closed. Operator RBAC is unchanged.

Runtime policy/binding configuration now also joins two fresh fixed-kind LISTs,
using the fixed part-of label and both ordinary/destroy-controller name labels
only as transport filters. Its independently frozen signed runtime catalog must
still contain exactly six policies and six bindings. Recorded mixed-package
templates, original UID/RV, fresh policy health and binding relationships remain
mandatory; each original opening/closing fence and every caller's complete pass
remains. It shares the strict pagination/response limits above, not baseline
membership or observations. Non-direct parent observers remain supported for
runtime configuration; baseline still requires its frozen direct parent. Actor
clients cannot use either collection path.

Strict parsing and finite collection bounds intentionally fail closed on
malformed or oversized foreign matching installations too. This is an
availability tradeoff versus named GETs, not permission to select or retain
foreign membership. Pagination can require more than two requests. Fewer
requests are not proof of lower CPU/allocation cost or a faster native journey.

The admission actor-access catalog and remaining non-Secret public inventory
still use at most eight fixed lanes of their existing named GETs. Complete
eligible keys and recorded mixed-package
templates, including CRD comparison targets, are frozen before launch. Every
member retains its individual whole-object checks; successful passes keep the
same request routes and counts. Workers own separate result slots, cancel on
refusal and all join before result assembly, the next pass or a closing fence.
No access/public-inventory LIST, new permission, cache authority, probe omission
or deadline relaxation is added.
This scheduling change is not a claim that the full native lifecycle fits its
budget; the exact candidate still requires that hosted proof.

None of these schedules is an atomic snapshot or continuous authorization guarantee,
nor do synthetic concurrency tests establish a native speedup or signed-lifecycle
certification. Every observed failure refuses the complete proof.

An opt-in phase-floor diagnostic records only closed category/kind labels and
membership, identity, RV, whole-row hash and other-change flags from the exact
refused accounting comparison. It distinguishes an invalid input floor/recipe,
invalid candidate and changed Rows/Accounts/leader evidence without retaining
objects, addresses, UIDs, RV values, hashes or provider errors. A hash change
does not identify spec versus status or which observation is newer. Accounting
copies Public from the floor; its diagnostic does not claim a fresh public GET.
Each accounting invocation and outer/checkpoint boundary resets the recorder.
No reads, retries, normalization, floor advancement or acceptance rules change.

Checkpoint refusals can also report fixed `typed-collection` and
`admission-settle` diagnostics from the same attempt. The typed record separates
original-journal checks, observer construction, complete collection and the
following local evidence fence. Its observer fields identify only reviewed
collection kinds, refusal categories and context states; no resource names,
credentials, response bodies or provider errors are retained. Settling records
its attempt count, elapsed nanoseconds, child state and immediate caller state
before cancellation. An active CLI parent alone does not rule out a shorter
child deadline. These records do not explain an earlier uncaptured refusal or
authorize a retry. The 90-second settlement and five-minute observation bounds,
request order and complete evidence requirements remain unchanged.

Named public GET replies may reuse only the strict JSON conversion of identical
complete response bytes. Every request still reaches the cluster, and status,
content type, complete body read, size/depth/node limits and original envelope
checks precede acceptance. Changed response bytes, including object status,
ownership or unknown members, cause a miss even if UID/RV match; all later
typed-schema, identity, authorization and
health checks still run. Each access constructor owns a separate memo with at
most 64 entries and 1 MiB retained raw bytes; otherwise-valid replies larger
than 64 KiB remain uncached. Private Secrets, actor/probe routes, LISTs, queries and
mutations are excluded. Raw bytes and graphs are privately copied, and readers
receive defensive copies. These are raw-byte/entry limits, not total heap/RSS
guarantees, and local allocation improvements do not certify lifecycle timing.

The separate reserved-metadata witness reads all sixteen fixed addresses: the
four reserved names across ServiceAccounts, Roles, RoleBindings and Services.
Only the API Service has a sealed signed template; the other three Service
addresses must remain explicitly absent. Every address, including absence,
requires discovery and a named administrator GET review in both uncached passes.
Recorded objects require original UID and sealed shape. Pending CREATE requires
the protected original acknowledgement, UPDATE admits only its precise signed
before/after states, and authorized DELETE admits its original before state,
narrow native foreground envelope or actual HTTP 404. Whole replies, including
allocation/status/dynamic metadata, must agree across the passes. The opening
receipt inode, bytes and durability are rechecked after the final journal read.
This private component does not grant effects or wire the full runtime guard.

The private behavioral composition is now written around those observations:
three inert positive producer CREATE rows; reserved account/name producer and
identity CREATE denials; named metadata, parent and classified Pod denials;
independent exact whole reads before/after each request; and final complete
effective-rule/executable, metadata, parent/descendant, journal and opening
receipt closure. It never persists seeds to fill absent named-operation cells.
The closed UPDATE constructor preserves the whole original and adds one fixed
annotation; unsupported tuples remain explicit negative permission reviews.
Actual constructor/current HTTPS race tests exercise active and retired runtime
integration, classified Pods and late cross-component drift. Their native
responses are synthetic: they do not substitute for full signed executable
certification with actual Kubernetes admission and runtime controllers.

The private descendant classifier now covers original Deployment → ReplicaSet
→ admitted Pod chains for the API and both controllers over all eight complete
native executable collections. It accepts only exact original owner identities
and signed active/target/previous execution templates, including stalled mixed
rollouts and validated native drain metadata. Unknown historical sets can only
be inert; they cannot authorize executing Pods. Readiness, minimum Pod counts
and deletion metadata do not establish identity or stoppedness. Repository-only
matches are not family identity; independent cold/stop checks retain their wider
absence obligations. The classifier preserves whole raw evidence, grants no
cleanup authority, and still requires full opening/closing guard integration.

The private forbidden-permission provider builds a finite, copied catalog from
original signed namespace/cluster access and all guarded generated executable
names. Both original software actors must return successful explicit negative
SSAR decisions for every row in two complete passes. Whole unfiltered native
LISTs and independent whole GETs, including unrelated executables, must remain
unchanged across the checks; dropped membership, changed ports, late grants,
access/policy drift and an unavailable negative review fail closed. Its
SSAR-only client cannot perform the reviewed operations.

Canonical proxy addresses alone are not exhaustive: native authorization keeps
raw colon-qualified names, including noncanonical numeric spellings. A separate
namespace-only, SSRR-only client therefore collects each actor's complete
effective native-RBAC rules, including inherited group and cluster grants.
Incomplete/error-bearing reviews refuse without fallback. Every actual finite
`resourceNames` address selecting a protected Pod or Service is examined,
including wildcard group/resource/verb grants and noncanonical port strings;
unrestricted proxy grants refuse. Raw rules and duplicate multiplicity are
preserved in order-independent opening/closing multisets. A literal `*` name is
not treated as a native RBAC name wildcard. This evidence does not adopt ambient
RBAC objects or replace original signed UID/resource-version witnesses. Neither
review-only purpose grants generic actor reads, mutations or credentials.

The complete effective guard and retained-reinstall protocol are implemented;
explicit legacy enrollment and native signed fresh/upgrade/authentic-rollback/
retaining-uninstall certification remain required. Original runtime predecessor
bytes are not rewritten to claim that they contained the newer non-rollback
protection.

## Read-only retained-world recovery reporting

The internal closed `RecoveryReporter` reads only the original Namespace and
its sealed installation journal, plus **all** current namespace PVCs. Reporting
works after a completed retaining uninstall without surviving workloads,
ServiceAccounts, admission fixtures, domain CRDs, or Secret reads. It includes
unlabeled and unrelated claims, even when their former owner no longer exists;
membership grants no ownership, adoption or permission to delete.

The reporter requires the unchanged, durable original bootstrap receipt and
independently trusted current signed packages. The original bootstrap package
can predate all three currently registered packages and must be verified
separately, not retied to the newest package or regenerated. `PinnedAnchor`
does not bootstrap a Namespace, repair local state, bind a journal or create a
lock file. A receipt's acknowledged UID alone does not prove Namespace shape;
the reporter independently checks its exact current signed shape and journal.

Two complete, bounded, unfiltered PVC enumerations must have identical sorted
whole claim items (including each UID, resource version and shape), bracketed
by unchanged original Namespace/journal checks and a final receipt check. Each
enumeration has a coherent list revision, but unrelated storage churn may
advance that revision between reads. Its second revision is report metadata,
not a namespace identity or a cold-world lock.

Output is bounded, JSON-escaped and allowlisted: original installation identity,
profile, journal revision/mode/stage, known package digests, public pending
action/address/original UID, and current PVC name/UID/resource version/PV name/
phase/deletion flag. It never dumps objects, labels, annotations, owner
references, arbitrary status text, credentials, private paths or raw errors.
Fixed guidance requires preserving original signed packages, protected receipts
and client/CA files; it forbids deleting the Namespace/PVCs or replaying an
uncertain effect with a fresh candidate. This is observation and recovery
guidance, **not** backup, coldness, detach, deletion or full lifecycle proof.
The separate administrator boundary exposes read-only inspection:

```sh
GOMAXPROCS=2 GOMEMLIMIT=1GiB go build -p 1 ./cmd/arcadectl-installer
./arcadectl-installer inspect \
  --namespace "$INSTALL_NAMESPACE" --profile "$INSTALL_PROFILE" \
  --bootstrap-package "$ORIGINAL_BOOTSTRAP_PACKAGE_PATH" \
  --package "$CURRENT_PACKAGE_PATH" --trust-key "$INSTALL_TRUST_KEY_PATH" \
  --state-dir "$EXISTING_PRIVATE_STATE_PATH" --bootstrap-receipt bootstrap.json \
  --kubeconfig "$EXPLICIT_PRIVATE_KUBECONFIG_PATH" --context "$EXPLICIT_CONTEXT"
```

Repeat `--package` for one to three independently trusted current/target/previous
packages. All paths are explicit, clean and absolute; the existing receipts
directory is euid-owned mode 0700 and the kubeconfig is a protected mode-0600
regular file. No state directory, receipt, Namespace, journal or credential is
created or repaired. The default five-minute timeout may be lowered but not
raised; cancellation and incomplete observations fail without partial output.

Kubeconfig input must contain exactly one complete, typed-strict v1 Config
document. The explicit context must select existing cluster/user entries, and
any nonempty context namespace must match `--namespace`. It requires an explicit
CA and exactly one static credential mode: bearer, a complete client certificate/
key pair, or complete basic credentials. Conflicting inline/file sources,
relative references, anonymous authentication, exec/auth-provider plugins,
impersonation, insecure TLS, configured proxies and URL queries/fragments/non-root paths
are refused. Selected references are frozen by protected bounded reads before
HTTP transport creation. It does not use SDK loaders/conversion, default context,
in-cluster credentials, system/default CA selection, environment kubeconfig
merges/proxy routing, credential refresh or persistence. A stdout failure is an
error and never leads to a mutation or retry. This command is not an API-client
fallback; the ordinary CLI remains API-only and the package command offline.
The development binary also exposes `install`, `upgrade`, `rollback`, `recover-admin`, retaining
`uninstall`, and explicit `resume`. These are **not production certified**;
the complete signed-binary lifecycle acceptance evidence remains pending even
though an earlier candidate passed both fresh-install cases. Use only
in an owned isolated test cluster until issue #27's acceptance evidence exists.

Mutation commands use the same strict static kubeconfig/trust boundary and the
closed production checkpoint provider. Every mutation requires an explicit
`--security-baseline ABS_PATH`: its separate artifact is authenticated against
the external trust key and compiled for the exact namespace/profile before any
cluster transport or protected installation state is opened. Fresh bootstrap
durably pins that digest before Namespace creation; resume cannot swap a valid
but different signed artifact or regenerate the original receipt. Historical
read-only `inspect` remains available without the flag. Historical receipt
readability does not authorize implicit enrollment or mutation.

The development command `enroll-baseline` is the separate explicit historical
path. Supply the same original `--bootstrap-package`, `--bootstrap-receipt`,
protected `--state-dir`, exact namespace/profile, static administrator
kubeconfig/context, trusted runtime `--package` inputs, separately signed
`--security-baseline` and original `--api-ca`. It rejects `--target-package`,
`--api-certificate`, `--api-key` and `--client-credential`: enrollment does not
retarget the runtime, create a namespace, rotate credentials or regenerate TLS.

Only an original completed installed runtime is eligible. Its protected first
source envelope records the authentic journal and retained world identities;
losing a claim cannot redefine that floor on retry. Introduction and ownership
use baseline-only Namespace CAS updates and at most one signed baseline CREATE
per Step, while keeping original bootstrap/CA/source and CREATE receipt
descriptors through proof intervals. A pending restart requests no CREATE
permission and performs no preview or CREATE; it can settle only the already
acknowledged original UID. After an error, inspect the protected checkpoint and
explicitly rerun `enroll-baseline`; a missing/empty original ACK receipt does not
authorize adoption or resend.

Runtime `Complete` is not enrollment success. The command must finish a
successful full enforcement proof against the actual baseline `Verified`
snapshot. A post-CAS proof failure preserves that actual checkpoint and reports
failure; it does not undo enrollment or change runtime/world intent. These
development paths have synthetic direct-TLS component coverage, not genuine
historical-binary/native migration certification. The latter and whole
exact-head CI remain mandatory before deployment or issue closure.

The closed lifecycle constructor binds the same complete live/retired baseline
verifier to ordinary runtime effects and the separate nonexecuting prerequisite
protocol. Completed baseline ownership alone is not current enforcement proof.
Fresh ownership uses bounded lifecycle Steps with prerequisites before every
ownership/recovery operation, no runtime effects in an enrollment Step, and
production reconstruction on restart. Native API-server tests on both exact
profiles cover this path, occupied policy/binding address refusal and missing
TLS input refusal. API-server ownership is not controller-manager typechecking
health or full effective enforcement. Explicit legacy enrollment and full signed
lifecycle certification remain mandatory; these changes do not certify deployment.

Within one live baseline behavioral proof, complete original access/configuration
UID/resource-version/template witnesses bracket the suite rather than every
individual nonpersistent dry-run. This changes refusal timing: fixed probes may
be sent before the suite rejects configuration drift. It does not permit a
persistent operation on that rejected proof. Every probe retains fresh version
and discovery checks, exact-operation authorization immediately followed by
the complete joined two-actor containment catalog before sending, and a fresh
complete containment catalog afterward. All behavioral cases, target
before/after observations, negative-permission catalogs and original
world/journal/receipt fences remain mandatory.

The private serial probe scope belongs to only that invocation, is poisoned by
refusal/cancellation/concurrent use, and is revoked and joined before the full
closing proof. Standalone probes keep their full per-probe witnesses. Final
fresh access/configuration verification and local receipt-identity confirmation
must succeed before returning proof success; native persisted edit-and-restore
changes resource version, and delete-and-recreate changes UID. These are paired
fresh observations of the witnessed objects, not an atomic cross-resource lock
or proof against arbitrary external authorizer changes. No success is reused
across Verify calls, lifecycle Steps, intent/effect boundaries, recovery,
retirement, or process restart. Existing persistent-write gates and complete
PR/main lifecycle CI remain unchanged.

The separate admission matrix can scope original access/configuration witnesses
to one fixed nonpersistent case. Both complete phase observations and the first
and final full unchanged checks remain. Every fixed case request, exact-operation
authorization, discovery check, whole-result validation, original Namespace and
journal check, and protected WAL/world identity check remains mandatory. The
destruction-seed and retained-marker cases keep their entire full path. Setup,
GC and leader renewals, persistent effects, cleanup, retirement and recovery do
not use this scope.

This changes refusal timing within that case: fixed nonpersistent requests may
precede closing refusal of access/configuration drift. It grants no persistent
operation and makes no atomic cross-resource lock claim. The private scope is
bound to the original driver, wire, case, snapshot and sealed local files;
copies, overlap, cancellation and refusal cannot transfer or revive it. It is
revoked and joined before the final full check and case publication. Probe
errors still require the full post-phase observation and applicable counterpart
read using the parent context; those reads cannot rescue the failed case.
Standalone callers retain full witnesses, and no scope crosses cases,
invocations, lifecycle effects, recovery or restart.

Add `--api-ca ABS_PATH`; for initial
installation also supply `--api-certificate ABS_PATH --api-key ABS_PATH`.
`install`, `upgrade` and `rollback` require `--target-package ABS_PATH`, which
must be one of the independently signed `--package` inputs. `resume` continues
the sealed journal's operation and target; it cannot turn an interrupted
upgrade into a rollback. Rollback requires the declared, completed predecessor.

Generated initial client/CA files are exported privately before Secret effects.
Retained operations can select a current rotated protected client file with
`--client-credential ABS_PATH`; they never regenerate a used candidate or bind
activation to the old bootstrap credential. Fresh installation refuses a
caller-selected client credential. The existing state directory must be safe
mode 0700 with non-writable ancestors. The operation timeout defaults to two
hours and is explicitly bounded to at most 24 hours. Failed effects are not
automatically retried; read-only `inspect` precedes an explicit `resume`.

### Recover an expired administrator after retaining uninstall

Ordinary reinstall refuses an expired verifier before changing the journal.
Use `recover-admin` only as the trusted Kubernetes administrator after a
completed, baseline-protected retaining uninstall with no API runtime.
Keep other administrators and lifecycle operations stopped throughout.
The original TLS certificate, CA, signed packages, baseline, bootstrap and
retirement receipts must still be valid. In addition to the retirement
read permissions, this command needs `update` on the single original
`arcadectl-admin-credential` Secret. Do not delete or initialize either Secret.

Use the original absolute paths and context. Set the positional arguments
in a dedicated shell so both invocations use identical trust inputs.

```sh
set -- --namespace "$INSTALL_NAMESPACE" --profile "$INSTALL_PROFILE" \
  --bootstrap-package "$ORIGINAL_BOOTSTRAP_PACKAGE_PATH" \
  --package "$CURRENT_PACKAGE_PATH" --trust-key "$INSTALL_TRUST_KEY_PATH" \
  --state-dir "$EXISTING_PRIVATE_STATE_PATH" --bootstrap-receipt bootstrap.json \
  --kubeconfig "$EXPLICIT_PRIVATE_KUBECONFIG_PATH" --context "$EXPLICIT_CONTEXT" \
  --security-baseline "$SECURITY_BASELINE_PATH" --api-ca "$API_CA_PATH"
./arcadectl-installer recover-admin "$@"
```

Only after success, set `RECOVERED_CLIENT_NAME` to the filename reported by
the command. Reinstall the same package within the new 24-hour lifetime.

```sh
./arcadectl-installer install "$@" --target-package "$CURRENT_PACKAGE_PATH" \
  --api-certificate "$API_CERTIFICATE_PATH" --api-key "$API_KEY_PATH" \
  --client-credential "$EXISTING_PRIVATE_STATE_PATH/$RECOVERED_CLIENT_NAME"
```

Recovery checks the retired policies, absent workloads, original inventory,
cold world and TLS material before and after the update. It dry-runs the
change, saves a fresh private client exclusively for this installation and
journal revision, then replaces only the token and verifier using the original
UID and resource version. The serial advances by one. Recovery leaves the
Namespace journal unchanged. The API is still absent until reinstall, which
performs the usual authenticated activation. Keep selecting that client for
resume and subsequent operations until the next rotation.

On interruption, conflict or uncertain response, preserve the candidate and
all original evidence. Stop for administrator investigation. A file alone
does not prove a committed update. Never remove it to force a retry or
replace the Secret. Recovery will refuse a second candidate for that revision.

For the #27 install and #29 operator journeys, record the Namespace, Secret,
GameServer, PVC and PV UIDs and world contents before uninstall. Exercise
ordinary expiry refusal, then the two commands above. Require a completed
same-package journal, unchanged retained identities and world contents, a
new serving Pod, and authenticated `/v1/auth/self` with only the new client
(the old token must return 401). Keep tokens out of the evidence.
`TestRetainedAdminRecoveryHTTPS` covers the controlled-clock recovery,
retained volume, signed Begin and API handler with a synthetic baseline.
`TestRecoveredAdminReinstallThroughActivation` follows the acknowledged
Secret through the coordinator's remaining reinstall effects with fixture
Kubernetes checks. The disposable-cluster journey still needs independent
kubelet and world content verification.

The closed production provider waits up to five minutes for CRD establishment,
healthy original admission-policy status, controller readiness and API/runtime shutdown using only the existing strict
read-only proofs, fenced by the unchanged original journal on every attempt.
It also waits for the complete initial phase before creating an admission
fixture WAL, allowing an already-created original controller to finish startup
and election while preserving absent/not-yet-created family semantics.
Once Applying has acknowledged the original signed API, and again for final
non-uninstall verification, that original API must first pass
the same complete serving-fingerprint proof and five-second quiet interval used
before activation, within its existing three-minute bound. This happens before
initial phase capture or WAL creation, with original journal and fixture-fence
barriers; it opens no forwarding/authentication channel. Missing original API
identity refuses. Applying before an API is acknowledged and uninstall retain
their existing partial-family contracts;
changes after sealing still fail the exact whole-object/RV comparisons.
After a reliably acknowledged original UID/RV DELETE, the lifecycle
only observes that exact intent for up to five minutes and independently
CAS-settles actual absence. Lost responses, replacement UIDs, journal drift or
read refusal remain pending; no DELETE is replayed by that wait. The lower-level
single-attempt primitive and explicit uncertain-effect recovery are unchanged.
For a baseline-protected Deployment, the same acknowledged-delete wait first
observes native convergence: an existing target must match its exact original
foreground-delete intent; after actual absence, the complete eight-family
executable observation must remain unchanged for five seconds. Original
Namespace/journal fences surround those read-only observations. Only then does
the unchanged full security proof and independent absence/CAS recovery run,
all inside the same five-minute budget. A failed full proof is not retried;
deleting Pods, unrelated workloads, metadata, status and resource versions
remain part of the whole comparisons. Preparation is not deletion completion,
mutation permission or authority to adopt a replacement.
Before the single authentication attempt, the complete original API serving
fingerprint must remain unchanged across observations for five seconds within
a three-minute bound. The caller's shorter deadline always wins. No effect,
behavioral admission run or authentication is retried by these readiness waits;
an incomplete or foreign observation never authorizes the next mutation.

Retaining uninstall leaves the original namespace, world claims, administrator
credentials and admission protections. It prints recovery guidance and has no
world-destroy command. Explicit `resume` first uses the closed original-fixture
recovery path: recorded attempted DELETEs are observation-only, while untouched
originals require newly validated UID/RV cleanup. Unknown CREATE, status-seed or
marker outcomes, and incomplete planned fixture runs remain fenced. Retirement
never substitutes for a new admission proof. This integration still requires
final tests and actual signed-binary lifecycle certification.

Read-only SDK observers share a bounded 200-request/second, burst-20 budget when
the original administrator configuration supplies no limiter, QPS or burst.
Explicit settings remain unchanged. This avoids resetting an independent burst
for every reconstructed observer. It changes neither mutation transports nor
authorization, scan completeness, response/page/memory limits or retry rules.
The sustained default is a resource policy, not a global installer HTTP cap:
effect transports do not use it. It permits more sustained API traffic than
the previous 100-request/second default without increasing the burst or request
concurrency. API-server capacity and contention must still be considered;
callers' explicitly selected lower limits are never replaced. A local timing
screen alone does not establish signed-lifecycle performance or certification.

The complete admission phase brackets EACH of its two full read-only passes
with fresh original actor/policy/journal witnesses. Within a pass, pinned
durable WAL/world identity is checked at every intermediate boundary, while
all native discovery/SSAR, typed and metadata pages, named GETs, storage checks,
paired whole Leases and final GC rediscoveries remain mandatory. The closing
remote witness and post-read local checks must succeed before its evidence or
phase floor advances. This private read boundary grants no effect, recovery,
retirement or reusable authorization; unbound GC and Lease observations keep
their full intermediate remote guards. These repeated observations are not an
atomic namespace snapshot or a continuous authorization guarantee.
The initial witness also opens the first pass, and a completed pass's closing
witness opens the next. A final witness closes the final configuration, public
inventory and (for V3) account observations. Redundant outer remote witnesses
within these read-only intervals are coalesced; each replaced boundary retains
the same three explicit local pin/durability/WAL checks. Warm renewal guards
and unbound observations are unchanged; no successful witness is cached for a
later phase or an effect.

Within a warm pass, an original ready controller's Lease can renew between its
metadata and whole-object LISTs. Only a complete forward-resource-version-only
refusal, with successful closing discovery/journal barriers, is eligible for
classification. The private classifier must reprove the original controller
chain and holder, immutable whole Lease shape, freshness and monotonic renewal,
every unrelated whole Lease, inventory and descendant closure, and fresh whole
signed public objects correlated to the refused metadata. A mismatch anywhere
else refuses immediately. At most three fresh complete collections share the
original 32 MiB collection-byte budget and existing parent deadline; discovery
keeps its original separate bounds, and exact current LIST authorization and
actor/policy/journal/world/WAL witnesses are repeated. No effect, setup, probe or
driver is retried. Refused data never becomes a successful `GCObservation`.
The final collection must exactly pair metadata and whole Leases. A private
invocation-local high-water mark rejects regression behind a classified renewal;
only a fully closed pass advances the accepted phase floor, which is retained
even if the next pass refuses. Cold and ordinary unbound readers remain strict.

The native full-admission harness can opt into private fixed stage/index and
read-phase/slot diagnostics for its single actual attempt. These retain no
objects, raw errors, identities or credentials and grant no callback, recovery
or replay. A diagnostic identifies an attempted/refused boundary, not its sole
cause or successful certification; all public errors and mandatory reads stay
unchanged.

Collection refusals further distinguish fixed opening/closing barriers,
metadata pages/shape/UID correlation, and whole Lease pages/membership/metadata
correlation. These labels do not disclose resource names, versions, paths or
responses, and do not distinguish a benign renewal from an unsafe replacement.
They cannot authorize retries or relaxation of ownership checks.

After a failed executable lifecycle Step, the installer also prints fixed
same-attempt diagnostic progress: the last checkpoint and whether it was
entered, passed or refused, plus bounded admission/activation stages when
available. Each Step has a fresh opaque recorder; entering another checkpoint
clears previous inner progress. A passed checkpoint must not be mistaken for
the cause of a later inventory/effect failure. Output contains no provider
errors, objects, names, paths, identities or credentials and performs no extra
cluster reads or retries. Errors, exit codes and protected recovery remain
unchanged. Diagnostics are progress, not proof or established root cause.

Successful and checkpoint-refused commands emit one final numeric `command-cost`
record. A successful, nonnil lifecycle Step (including explicit baseline
enrollment) also emits a `step-cost` record after all of that Step's operations
have joined, before another Step starts. These are cumulative counters from the
same command, not per-Step or exclusive costs. No concurrent snapshot is taken;
an interrupted command may have only earlier joined-Step records and no final
record. Diagnostic output failures do not change an effect, exit code or retry
decision. Neither output nor these counters certify a successful lifecycle.

Each record includes `sdk-wait` calls,
returns and inclusive Wait-call wall time for the internally created shared
SDK read limiter. Instrumentation does not select or replenish the shared
default budget documented above. Each Wait delegates exactly once with its
original context and result, including cancellation/refusal; no recorder or
request data is retained by the limiter. Explicit caller rate settings/limiter pointers,
non-Wait methods, and contexts without a command recorder remain unmeasured.
Zero counters therefore do not prove zero SDK work. Inclusive elapsed time is
not sleeping time, CPU time or proof success; overlapping costs cannot be summed.
Response-body processing remains outside this measurement. No rate tuning,
deadline change, extra request or performance improvement is implied.

The signed-binary Kind harness forwards only complete newline-terminated cost
records with the exact fixed field order and canonical unsigned 64-bit values.
It rejects unknown, reordered, duplicate, oversized and unterminated lines.
Cost forwarding has a separate finite cap (513 records per child); it does not
consume the existing 512 stage/revision record allowance. Every successful
current-child command must have one cost record per attempted stage/Step, a
bounded monotonic series of joined-Step costs, and exactly one final aggregate
matching the last joined-Step record. The
authentic historical binary predates these counters and is not relabeled or
subjected to this new output contract. All original completion and data checks
remain required.

An independent early CI job runs all installer CLI race tests, the pure tagged
cost/progress controls and tagged vet checks before long signed-binary jobs can
start. The required aggregate also fails closed on this job's failure,
cancellation, skip or missing result. Diagnostic regressions therefore execute
even when a later native lifecycle fails; no existing native or race gate is
replaced or weakened.

The signed-binary Kind harness can additionally capture the **current child**
CPU profile through a private Linux-only two-descriptor protocol. Ordinary
installer invocations have no profiling flags, environment toggle, output path
or HTTP listener. Recognition requires a purpose-named, sealed read-only memfd
bound to the exact owner/mode/device/inode of a nonblocking output pipe;
unrecognized descriptors remain untouched. The successfully started session
owns its profile, marks those descriptors close-on-exec, and closes them after
joined Stop. Exec'd descendants do not inherit them. Start failure never stops
another active profiler. Normal returns,
including caller deadlines and graceful signals, explicitly join the owned
profile before preserving the original exit code. A forced kill/crash cannot
promise finalization. The authentic historical executable and its launch
remain unchanged and receive no diagnostic descriptors.

Compressed capture has an independent 8 MiB cap with sticky overflow refusal.
The joined memory sink is flushed using finite nonblocking writes, a 500 ms
attempt window and an attempt ceiling; this does **not** bound Go pprof's
internal aggregation memory, symbolization CPU, Stop duration or total RSS.
The parent drains before launch, discards overflow, closes its inherited copies
after Start, and joins every completion/failure path. Only that private drain
has a one-second post-exit deadline. No operation/fixture/test/job deadline,
request, proof predicate, authority or rate limit is changed.

Raw CPU profiles, labels, symbols, source/executable paths, addresses and build
IDs remain in memory and are never retained, printed or uploaded—even on a
decoder failure. Bounded single-member checksum-valid gzip and a closed pinned
Go CPU protobuf parser must pass before any summary is reported: labels,
comments, unknown fields, malformed/duplicate references, arithmetic faults,
unexpected mappings and exceeded collection/expanded-attribution bounds refuse.
The decompressed limit is independently 32 MiB. Input strings are bounded and
referenced, not certified free of private material; only a new numeric summary
with literal reviewed category names can cross the output boundary. Serialization
also refuses caller-constructed unknown categories. Mapping checks are custody
guards, not cryptographic executable certification.

The fixed `installer-child-cpu-summary-v2` record binds candidate source/dirty
state, current executable SHA256, literal profile/mode/command and actual
command outcome. Its `refusal` object contains only numeric `stage` and `bound`.
Stage 0 means no parser refusal; 1 envelope, 2 expansion/trailing input,
3 protobuf grammar, 4 references, 5 schema/privacy, 6 work bounds, and
7 sample accounting. Only stage 6 has a nonzero bound: 1 fields, 2 records,
3 stack depth, 4 stack references, 5 inline lines, 6 expanded attribution work,
7 string bytes. Available and capture-incomplete records require both numbers
zero; CPU-format-unavailable requires a reviewed nonzero stage and no CPU
summary. These report the first check actually encountered, not a unique cause
for multifault input or evidence of the installer's timeout cause. Historic v1
records remain v1; strict consumers must select the matching record version.
A failed command can still have usable CPU samples; a too-short
or killed command may have none. Unavailable diagnostics never replace the
installer's result: if private capture setup fails before launch, the same
unmodified command runs exactly once without profiling. No raw fallback is
emitted. `flushTimeliness` is always
`not-certified`: a valid final frame alone cannot establish that the child's
Stop returned true or its final write finished within the attempt window.
Flat CPU categories partition sampled CPU; cumulative categories overlap and
must not be summed. Profiling itself adds overhead, and CPU attribution neither
measures limiter/network/filesystem sleep nor proves a timeout fix. These are
diagnostic foundations; actual lifecycle and exact-candidate CI remain required.
The existing fixture wall counter is snapped before parent decompression,
attribution, serialization or logging; it still includes private setup/drain
overhead around Start/Wait. ProcessState user/system CPU belongs to the child,
including its profiler work—not the parent's decoder CPU.

An acknowledged baseline Deployment deletion additionally records its last
closed preparation step (original fences, target read/original envelope,
executable collection, absence/quietness, full guard, or post-guard target read)
and an active/refused/cancelled/deadline status. Observed expiry of the existing
five-minute ACK wait or its two-minute collection child is distinct from the
outer command context, which may still be active. A collection refusal remains
coarse: it does not identify a provider cause. No error text, object value,
timeout override, extra observation, exemption, or retry is introduced.
Its separate `acknowledged-delete-observation last-completed` line preserves
`unknown`, `draining` or `quietness` across a later opening/refusal step.
`draining` means a completed observation still found the original deleting
target; `quietness` means a completed whole-executable observation was waiting
for the quiet window, not that the window or full proof passed. `unknown` means
neither observation completed. Each fresh Step/checkpoint resets this record.
These labels distinguish prior progress from the final overwritten opening
label; they do not identify why a collection was slow or why objects changed.

Only after an authentic historical installer subprocess fails, the native test
harness may perform a separate failure-only observation. It reads the existing
bootstrap, original journal and canonical RecipeV2 WAL, and addresses only the
already acknowledged original plain-Pod UID. An unknown CREATE never gains
identity from a name lookup. It emits fixed categories/booleans for original
GET, timestamp presence/ordering, initial status and manager-record shape,
one complete bounded LIST/GET correlation, and closing GET/journal/WAL drift.
The LIST uses one fixed guarded GET with `limit=64`, no continuation or retry,
and the original 1MiB response cap. Only literal omission of both native item
TypeMeta fields is normalized; explicit null/empty/partial/wrong envelopes are
refused. A 30-second child context bounds network observation beneath the
original fixture budget; synchronous local bootstrap durability checks are not
a hard wall-clock bound. This path performs no object or private-file mutation,
cleanup, fixture locking, UID adoption, admission probe or lifecycle replay.
It leaves the predecessor bytes and failed result unchanged. These later
observations neither certify the earlier CREATE response nor establish its
root cause; timestamp presence and manager strings are not full validity or
authenticated software identity.

The development native gates are separate and mandatory in the committed CI:
four complete public admission runs (profiles 135/137, cold/warm) and three actual
signed-installer executable runs. Both profiles exercise current-package fresh
install and retaining uninstall. The profile-137 transition fixture builds the
exact pre-baseline installer hotfix at
`2106372de2f2c8bb636e2369a04b1d2ccaeaca48` to install the exact declared legacy
package without a baseline flag. This diagnostic-only installer is a direct
descendant of timestamp hotfix `15c63004cd1ddab3f561acaf783348faf72b7ee7`, itself
a direct descendant of original `2e897ca3b76617ac63c4a294d7ba8c908dcc368b`.
The earlier executables and their results remain unchanged; this is not their
relabeling or successful certification. The signed runtime
package, API/controller source `7dcbad6497782c198c7b142a6a8b902dead4b79e`, images
and compatibility declaration remain unchanged. The current executable explicitly enrolls
that genuine historical journal, then upgrades, rolls back and retains worlds
on uninstall. Independent checkpoints require an initially absent baseline,
unchanged original runtime and bootstrap/client/CA bytes, a nonempty original
claim floor, preserved predecessor manifest/signature/payload bytes and durable
source provenance. This expanded native journey still needs successful
execution: earlier candidates include an upgrade deadline and a historical
initial-install admission/accounting refusal. Neither result becomes a pass.
Fixture source, component passes and fresh-install passes are not migration
certification.
Its predecessor runtime images are built from the pinned original
Git tree, not current code carrying predecessor labels; that CI job fetches the
original tracked history. The binary harness creates no Arcade resource before
invoking the installer and does not directly bind/fabricate a journal stage.
The pre-baseline installer commit was a PR ancestor, not a linear-main ancestor.
CI therefore fetches the preserved read-only `refs/pull/62/head` from the exact
authoritative repository into a local fixture ref, then checks that the pinned
commit is its ancestor and has tree `77589f36c0840e1266878eb35ce38146d2761e6a`.
It additionally checks both exact parent edges and all three pinned trees.
Only the exact pinned commit is archived/built, never the moving PR tip. This
keeps the test available after squash merge and branch deletion without changing
branch protection or creating a release tag. Clean local clones running the
transition gate must acquire the same history first:

```sh
git fetch --no-tags --no-recurse-submodules --no-write-fetch-head \
  https://github.com/gobha-me/arcadectl.git \
  '+refs/pull/62/head:refs/arcadectl-fixtures/pr62'
git merge-base --is-ancestor \
  2106372de2f2c8bb636e2369a04b1d2ccaeaca48 refs/arcadectl-fixtures/pr62
test "$(git rev-parse '2106372de2f2c8bb636e2369a04b1d2ccaeaca48^{tree}')" \
  = 77589f36c0840e1266878eb35ce38146d2761e6a
test "$(git rev-parse '2106372de2f2c8bb636e2369a04b1d2ccaeaca48^')" \
  = 15c63004cd1ddab3f561acaf783348faf72b7ee7
test "$(git rev-parse '15c63004cd1ddab3f561acaf783348faf72b7ee7^{tree}')" \
  = f6ed281f6bfb2896e2dab14297cdf4e37e5f970c
test "$(git rev-parse '15c63004cd1ddab3f561acaf783348faf72b7ee7^')" \
  = 2e897ca3b76617ac63c4a294d7ba8c908dcc368b
test "$(git rev-parse '2e897ca3b76617ac63c4a294d7ba8c908dcc368b^{tree}')" \
  = 6ba09e173b112c60a7c38d78cebf62e6d2859ec9
```

Before building that archived installer, the native harness checks that its
six exact selected test roots are declared in the two untagged source files.
It then requires their serial, uncached `go test -p 1 -count=1 -timeout=10m`
execution to succeed. This is a required gate, not a claim it has already passed.
Compilation remains subject to the original parent fixture context; the test
timeout does not cover compilation. These source/unit checks are not migration
certification.

The diagnostic-only descendant appends fixed accounting-refusal labels while
preserving the original compound predicates, evaluation order and phase IDs.
`original-row-final-check` still covers phase validation OR baseline comparison;
`original-row-duplicate-uid` also covers accessor failure. Labels do not identify
a provider cause or permit changed rows. Source-erasure/token-fidelity tests,
cold/warm RecipeV2 comparisons, before-images and zero-effect assertions guard
that boundary. No additional observation, replay or budget change is introduced.

The preceding installer-only timestamp hotfix removes two invalid ordering assumptions;
it does not add baseline support, change runtime payloads, adopt dry-run UIDs,
relax original-identity/WAL/whole-object checks, add retries or change budgets.
Kubernetes 1.37.0 [runs field management before REST creation](https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/apiserver/pkg/endpoints/handlers/create.go#L183-L192),
[samples managed-field time independently](https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/apimachinery/pkg/util/managedfields/internal/managedfieldsupdater.go#L48-L56),
then [stamps REST metadata](https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/apiserver/pkg/registry/generic/registry/store.go#L501-L507)
with [a separate creation-time sample](https://github.com/kubernetes/kubernetes/blob/v1.37.0/staging/src/k8s.io/apiserver/pkg/registry/rest/meta.go#L34-L37).
Thus an installer-main managed timestamp can precede creation across a second
boundary. Both whole-original and marker dry-run checks preserve canonical,
nonzero, finite, upper-bounded timestamps; marker status and persistent-marker
creation floors, main-time nonregression and exact remaining bytes still apply.

The original `2e897` refusal under candidate `c298ce6` remains a failed historical
result with unknown cause. The separate bounded current-native discriminator
observed 100 distinct valid responses without an earlier timestamp; that no-hit
is inconclusive, not reproduction, refutation or attribution. Deterministic
regressions plus upstream source establish the hotfix defect independently.
The new installer descendant must complete the entire original install,
explicit enrollment, upgrade, rollback and retaining-uninstall journey anew;
no old failure or component success supplies certification credit.

Each binary fixture has a finite 330-minute outer budget, below its 340-minute
Go test and 350-minute CI job bounds. Every individual command and behavioral
proof still has its own shorter deadline; no old result replaces current proof.
Current-package install commands in the fresh-profile fixtures explicitly
select the supported `--timeout 3h`. These native fixtures exercise fresh
install and retaining uninstall, not retaining reinstall. The prior
1.35 CI install reached final admission post-observation but refused exactly
two hours after command start; default-timeout installation was not proved.
This changes that test-selected caller budget, not the CLI's two-hour default,
24-hour supported maximum, whole-test bounds or any inner proof deadline.
Historical/transition and uninstall commands still select two hours. A larger
fixture caller budget neither fixes the separate five-minute DELETE-ACK
failures nor proves default-timeout performance. On a refused Step the CLI
prints only a fixed parent-context status (active/deadline/cancelled/unknown),
never provider errors, context values or cancellation causes.

Those executable tests also preserve the exact namespace, retained protection
and Secret identities, unchanged local client/CA bytes, and two nonbinding
Pending namespace claims (managed and unlabeled). This is claim retention, not
new physical-world/backup evidence; the existing real Factorio/CSI lifecycle and
recovery jobs remain required separately. These gates are committed CI jobs,
not optional local additions. Their presence and successful compilation do not
certify this development tree; the complete exact-commit run must succeed.

```sh
GOMAXPROCS=2 GOMEMLIMIT=1GiB go build -p 1 ./cmd/arcadectl-package
./arcadectl-package --help
```

`build` requires explicit version, full source commit, source timestamp,
controller/API image digests, and external signing and trust keys. It never
generates keys, discovers trust, connects to Kubernetes, or publishes a release.
Supply a PKCS#8 Ed25519 private-key PEM and the independently trusted matching
PKIX Ed25519 public-key PEM. The private key must have mode 0600 under a
current-user-owned 0700 directory. Public trust keys must not be group/other
writable. Paths must be clean and absolute, without symlinks or hardlinked keys.

### Release-candidate handoff

For a release candidate, the later release workflow must supply a clean, exact
source commit and its Git commit timestamp, actual published controller/API
image digests built from that source, and an external release signing identity
with an independently distributed trust key. A disposable test registry,
random native-test key, mutable tag or signed declaration alone cannot supply
that provenance. Signing keys must never be supplied to untrusted PR code.

Build twice into separate new protected directories using identical explicit
metadata and keys. Compare every package file byte-for-byte, independently
verify both outputs, and retain the signed manifest, detached signature,
payloads and checksums with the candidate. Any predecessor must additionally
resolve to its exact previously verified package and source/image identities.
The commands below implement generation and verification, not these publication
or provenance gates. Required exact-main CI must be green before tagging or
publishing; #39/#41 supply the remaining release automation and evidence.

After assigning the explicit public metadata and private key paths locally:

```sh
./arcadectl-package build \
  --version 0.1.0-rc.1 \
  --source-sha "$PACKAGE_SOURCE_SHA" \
  --source-epoch "$PACKAGE_SOURCE_EPOCH" \
  --controller-image "$PACKAGE_CONTROLLER_IMAGE" \
  --api-image "$PACKAGE_API_IMAGE" \
  --signing-key "$PACKAGE_SIGNING_KEY_PATH" \
  --trust-key "$PACKAGE_TRUST_KEY_PATH" \
  --output /absolute/private/packages/candidate

./arcadectl-package verify \
  --package /absolute/private/packages/candidate \
  --trust-key "$PACKAGE_TRUST_KEY_PATH"
```

Images require actual nonzero SHA-256 digests. The timestamp is explicit, not
the current time. Identical metadata, renderer inputs, and signing identity
produce identical contents: `manifest.json`, `signature.json`, and exactly
`manifests/{anchors,api,controller}.yaml`.

Output must be a new directory beneath an existing current-user-owned 0700
directory. Its basename starts with a letter/digit, contains only letters,
digits, `.`, `_`, or `-`, and has at most 128 characters. Private staging,
exclusive creation, fsync, and atomic no-replace publication prevent overwriting
an existing output. Final contents are authenticated again after publication.
An unconfirmed publication/durability error means output or staging may remain:
preserve them and verify the requested output before further action. It does
not mean nothing changed. A stdout failure also leaves published output intact.

The detached signature authenticates canonical metadata and exact payload
checksums using the supplied trust key; a bundled key cannot establish trust.
Verification also requires byte-exact reviewed renderer outputs. Validly signed
arbitrary manifests are not authorized. Packages contain no inline credentials,
private TLS keys, arbitrary pod fragments, host paths, or privileged modes.

Signatures do not prove image/source provenance, reproducible image builds, or
runtime certification. The current Kubernetes 1.35.8/1.37.0 declarations still
need package-lifecycle evidence. TLS, restricted Pod security, admission policy
support, CSI storage, game networking, image-registry access, and Restic/S3
readiness are separate prerequisites; the installer does not provision a storage
driver, LoadBalancer, or backup repository.

## Exact predecessor fixtures

`--legacy-source` accepts only frozen source
`7dcbad6497782c198c7b142a6a8b902dead4b79e`, its original templates, the default
namespace, and the Kubernetes 1.37.0 declaration. Supply images actually built
from that source; relabeling current binaries does not prove upgrade/rollback.
The 31 original embedded assets are preserved byte-for-byte under
`config/legacy7dcbad/`, outside current asset globs. Legacy rendering and the
original whole-tree checksum both use this frozen filesystem, so current
namespace Role or template changes cannot silently alter the predecessor.

Current packages can declare `--predecessor /absolute/package/path` and
`--predecessor-id ID`. The predecessor is externally verified and checked
against the frozen renderer. Metadata binds its exact canonical manifest digest,
source, images, namespace, and profile. This does not authorize adopting an
unsigned or unowned installation. CRD compatibility and rollback to complete
prior templates remain installer checks, not an image-tag change alone.

## Ownership and interruption contract

The bounded journal uses a Namespace annotation, not a ConfigMap or an expiring
Lease. Controllers can write ConfigMaps but cannot write Namespace objects.
Only public original identities, reviewed resource addresses, package digests,
and mutation intent belong in the journal—not tokens, verifier bundles, TLS
keys, or private filesystem paths.

A private durable receipt records installation identity and the create attempt
before namespace creation. Only its exact nonce and reviewed namespace metadata
can confirm a genuinely lost response only during the original invocation. An
attempted unconfirmed creation is never replayed, even if a read currently
returns NotFound. Restart without a durably pinned original UID remains
unresolved even when a later same-named object has a copied nonce. Known Create
acknowledgement UIDs are pinned before shape acceptance and before binding the
cluster journal. Namespace replacement, ownership drift,
weakened Pod security, or a concurrent revision causes refusal.

Journal updates use one original-UID/resource-version-controlled write. A lost
response is success only after exact candidate readback on the same UID. Pending
intent cannot be overwritten or settled by changing unrelated inventory, and
retained objects cannot be journaled for deletion. This machinery does not prove
live workload safety: the engine must still quiesce admission/controllers,
repeat complete safety observations, prove actual policy denials, and preserve
retained worlds and recovery credentials.

A successful original CRD CREATE acknowledgement can precede native
establishment/status bookkeeping. Before opening the complete prerequisite
proof, the original invocation observes the whole acknowledged CRD until it is
unchanged for one second, with a 90-second bound inside the caller deadline.
Original UID, signed shape, nonce, generation, journal and the same protected
receipt must remain valid throughout. This read-only preparation neither retries
a failed proof/Step nor repeats CREATE or journal CAS; explicit recovery and
unknown/lost acknowledgements do not enter it. The full fresh prerequisite proof
still runs afterward, with unchanged RV/policy/catalogue checks. Changes detected
by that proof still refuse and retain the exact pending intent. Quietness is not
an atomic cluster snapshot, readiness, mutation authority or native lifecycle
certification.

## Authoritative retaining-uninstall observations

The internal observer reads all pages of five domain-record collections, Jobs,
Pods, Leases, PVCs, Secret metadata, and admission policies/bindings without
selectors or cache-only resource versions. Every collection needs a nonempty,
consistent resource version and a final page; an expired/failed page, repeated
continuation token, or malformed response discards the whole observation.

Secret and recursive-owner reads negotiate only Kubernetes partial metadata.
The transport rejects full-object fallback responses before client-go decoding,
then strips annotations, labels, managed fields, and other unnecessary metadata
before response logging. Private last-applied Secret annotations do not become
safety evidence. Server errors and warnings are not reflected into diagnostics.

Recursive owners are resolved through uncached exact-version discovery, with
known resource names/scopes checked independently. Original inventoried UIDs
are required for cluster-scoped retained anchors; unknown, replaced, deleting,
cyclic, contradictory, or out-of-scope owners are refused. The original
Namespace identity, journal document, and resource version must be unchanged
before and after all reads.

Bounds include a five-minute observation deadline, 30-second HTTP request
timeouts, 4 MiB per response, 8 MiB per collection, 32 MiB aggregate list bytes,
32 MiB recursive evidence, 256 pages per collection, 10,000 objects/nodes,
128 owner references per object, and 64 owner edges per path. Exceeding a bound
requires explicit administrator investigation; it is not empty/safe evidence.

The collection/aggregate byte budgets count serialized retained evidence after
transport metadata sanitation, not cumulative network traffic. Object-count,
page-count, per-response, recursive-evidence, and deadline bounds also apply.

These unit and TLS HTTP tests do not certify a live cluster package lifecycle.
The observation is not atomic across Kubernetes collections, an admission
denial proof, or a lock. The integrated engine additionally checks runtime-owned
templates, stops API admission and controller Pods, repeats the safety barrier,
and preserves worlds and recovery credentials through upgrade/rollback/uninstall.
Only the complete native lifecycle gates can certify that composition.

## Signed live-resource contracts

The internal mutation contract checks whole objects against sealed package
templates plus narrowly reviewed Kubernetes defaults. Unknown fields are refused
before typed conversion; nested CRD schema shape is also compared without
discarding unknown keys. Typed quantities compare by numeric value. RBAC rules,
subjects and role references, API Service routing, Deployment containers,
worker images, and admission specifications remain part of the signed contract.
Matching dry-run and live webhook output does not authorize an unsigned change.

Only original UID/resource-version inventory can authorize an update. Candidates
copy no arbitrary live fields: they preserve validated single-family Service
allocations and bounded Deployment revision bookkeeping. Paused variants exist
only for the two controller Deployments, not as a substitute for deleting API
admission and proving that its actual Pods and endpoints are gone. Namespace
dynamic annotations must equal the exact sealed public journal observation.

Before upgrade/rollback, each CRD must have the unchanged signed schema and
None conversion, one served/storage `v1alpha1`, exactly that stored version,
accepted original names, and healthy nonduplicated establishment conditions.
Any present aggregate/condition observed generation must be current; an absent
feature-gated observed-generation field does not invalidate older profiles.
Deleting/migrating/nonstructural CRDs and healthy-object metadata finalizers
are refused. This first supported transition performs no schema conversion or
storage migration; future such transitions need an explicit reviewed plan.

The isolated Kubernetes 1.37 API-server gate independently checks all 38 public
resources through create, dry-run update, original UID/RV update and readback,
including the durable Namespace bootstrap. The normal envtest CI target includes
this gate. Synthetic predecessor/current/rollback tests restore complete prior
Pod templates, including API namespace configuration removal and paired
controller/worker image rollback. These are not genuine predecessor-binary or
full package-lifecycle certification; Kubernetes 1.35.8 runtime proof remains
pending. Original serving-identity checks and direct HTTPS activation are
implemented below; full runtime activation, admission behavior, quiescence and
lifecycle CI remain engine responsibilities.

## Journal-before-effect resource writes

The internal administrator effect layer now executes signed public-resource
creates/updates and original-UID/RV deletes (foreground except for the separately
proved retired namespace-access leaves described below). It confirms the exact
Namespace journal and full signed Namespace shape, independently checks dry-run
admission, saves the public intent, then sends at most one real mutation request.
It never adopts an existing object by name or labels. Updates preserve original
UID/RV and only the reviewed server assignments. Namespace bootstrap and journal
CAS use the same single-attempt HTTP provider, rather than the typed client's
internal Retry-After retry behavior.

The provider uses verified HTTPS, HTTP/1.1, non-replayable JSON write bodies and
an inner per-request attempt guard. Redirects, raw server errors/warnings and
unknown resource mappings are refused. Responses are bounded to 1 MiB,
64 JSON nesting levels and 200,000 tokens; duplicates are rejected and integers
are preserved. Writes request strict field validation. External auth plugins and
custom base transports are unsupported. File-backed certificate/key/CA/token
inputs are read as bounded protected snapshots; no background credential-file
rotation can reflect private reload errors. The source kubeconfig is not changed.

Generic and non-strict private fixture GET 404 replies may discard at most
8 KiB plus one sentinel byte of
uncompressed native body beneath the response sanitizer, allowing a small
Kubernetes Status to reach its real EOF and reuse the frozen HTTP/1.1 TLS pool.
Known oversized and auto-decompressed replies skip this discard. Strict
CREATE-counterpart fixture reads retain their exact native Status validation;
mutation and probe reply paths are unchanged. Bytes and read errors are never
decoded, retained, logged or reflected; the public fixed NotFound classification
and sanitized body/headers remain unchanged. Incomplete/oversized reads close
the original body without a retry. This byte bound is not a fast-failure or
total-wire bound: a slow body can wait until the earlier caller cancellation or
existing 30-second client ceiling, with no added timer, goroutine or deadline
extension. Pool reuse is connection hygiene, not cached authority or proof that
the hosted installer deadline is met.

Every Create also prepares a protected, durable local receipt before the effect,
then pins its acknowledged original UID before readback/settlement. The original
call may pin a lost response's immediately correlated signed readback instead.
Explicit recovery requires the exact receipt bound to Namespace UID,
installation ID, object address, package, template hash and saved nonce. A copied
nonce on a replacement UID cannot authorize adoption. An interrupted Create
whose UID was never durably pinned remains unresolved, even if a later object
looks correct: manual original-identity investigation is required. Keep these
receipts with the protected bootstrap evidence; never regenerate them on resume.
Definitively rejected Creates cannot establish ownership from a later matching
readback. Fixed, sanitized HTTP rejection classifications remain distinct from
genuinely ambiguous transport/response loss for public resources, bootstrap and
private Secrets; a raced object with copied nonce/shape is not adopted.

Recovery observes and settles only; it does not repeat dry-run or real writes.
Accepted deletion is not absence. Deleting objects, replacements,
unchanged before-state, unreadable evidence and journal races retain pending
intent. Recovery also enforces the original stage/package/action contract:
quiescence may delete API admission and pause the original controllers;
application installs the target's ready templates; uninstall only deletes
non-retained runtime inventory. Namespace, CRDs, admission policies, credentials
and world claims are not deleted by this primitive.

Unit and TLS HTTP tests count mutation attempts under Retry-After and a retrying
wrapper, exercise lost acknowledgements/readbacks/settlement, and refuse UID,
nonce, shape, receipt and journal substitution. The isolated Kubernetes 1.37
API-server gate covers all 38 public-resource journaled creates plus two private
Secret creates, a genuinely lost Create acknowledgement, unavailable-readback recovery, and original-UID/RV
update through the production provider. The gate also manually creates a
ReplicaSet and Pod with ServiceAccount admission enabled to check native Pod
defaults and token projection. No kubelet or workload binary runs; this does
not prove a full installation, upgrade, rollback or retaining uninstall.

This effect layer alone is not a user-facing installer or permission/safety
proof. The integrated lifecycle orchestration establishes prerequisites, CRD
status/discovery, behavioral admission denials, owner/GC retention closure, real
API/controller quiescence, credential/TLS activation, repeated safety barriers
and recovery guidance before issuing effects. Full binary lifecycle acceptance
still requires the complete exact-commit CI evidence described above.

## Private administrator and TLS candidates

The internal fresh-install Secret workflow prepares one protected canonical
candidate envelope before any Secret effect. It binds the original Namespace
UID, installation ID, target package and two distinct saved create nonces.
The administrator candidate uses the existing credential format, principal,
serial and verifier rules. Resume reloads that exact candidate; it never
regenerates a token, overwrites foreign output or adopts an existing Secret.
TLS remains an explicit prerequisite supplied through bounded protected files,
not inline package values or automatic CA provisioning. The pair must match,
chain to the supplied CA, be currently valid for server authentication and name
`arcadectl-api.<installation-namespace>.svc`.

Private client JSON and CA outputs are saved before the real effect. A separate
bounded, redacted HTTPS path permits only the two reviewed Secret names and
supports GET and Create, not replacement, rotation or deletion. Independent
dry-run admission must preserve complete metadata, type and private contents.
The Namespace intent/inventory records only original Secret UIDs and public
nonces; Secret template hashes remain empty. Tokens, token digests and TLS keys
never enter this public journal. Diagnostic formatting of candidate envelopes
is redacted for pointer/value forms and every formatting verb.

The same single-attempt, acknowledged-UID receipt and no-replay recovery rules
apply to private Creates. Resume also reconfirms exact protected inode/content,
file fsync and directory fsync before trusting visible candidate files, existing
exports or original-UID receipts. Visibility after uncertain publication is not
proof of durability. Changed private contents, replaced files, weakened directory
protection or unconfirmed persistence refuse further authority.

Retained-credential verification reads the original inventoried Secret UIDs
without rewriting them. It permits valid administrator rotation in the existing
format; it does not require the expired initial candidate to remain usable.
The Kubernetes 1.37 API-server gate now creates all 40 resources, recovers a
private unavailable readback without replay, correlates a genuinely lost private
Create acknowledgement, checks retained Secret identity and verifies absence of
private material in the journal. Native admission checks create a Pod object,
but execute no workload binary: genuine predecessor-binary upgrade/rollback
and retaining-uninstall lifecycle certification are still pending. This
internal workflow is not a released installer CLI or an authorization/safety
proof for those operations.

## Original serving identity and direct authenticated activation

The internal read-only serving observer binds the original inventoried Service,
API Deployment and ServiceAccount to their signed target contracts. Complete,
unfiltered EndpointSlice pagination must have one consistent list version and
no repeated names, UIDs or continuation tokens. Reads are limited to 32 pages,
1,000 objects, 4 MiB aggregate and one minute; individual responses retain the
provider's strict 1 MiB JSON budget. There is no general Pod/ReplicaSet mutation
mapping or metadata-to-full-Secret fallback.

The sole ready endpoint must refer to the exact original Pod UID. Its sole
controller owner must be the original ReplicaSet owned by the inventoried API
Deployment. ReplicaSet selectors and templates, Pod metadata and the full
admitted PodSpec must match the signed workload. Only reviewed native fields
are normalized: scheduler node assignment, default service links, consistent
deprecated ServiceAccount alias, default priority/preemption, two default
NoExecute tolerations and the exact standard projected ServiceAccount token
volume/mount. Additional containers, environment, security settings, projection
sources, annotations or altered owners are refused. Readiness and observed
generations must be current. Original Namespace/journal barriers surround the
reads; these observations are not a distributed lock or atomic cluster snapshot.

Direct activation derives its HTTPS destination only from this proved Pod IP
and fixed port 8443. It uses the fixed service DNS SAN, validates current
administrator/TLS bytes from the same original-UID Secret reads, and binds the
client constructor's protected credential/CA snapshot reads to exact file
identities. In addition to normal CA/SAN validation, the TLS handshake pins
the peer leaf to the validated original TLS Secret before HTTP authorization.
An A-to-B-to-A file rewrite or a stale same-CA/SAN certificate cannot launder
unbound authentication material through outer before/after checks.

The actual HTTPS `/v1/auth/self` response must identify the stable administrator
and original installation namespace. Full route and file/Secret identities are
reobserved after dialing, before TLS/bearer transmission, and after successful
authentication. Activation writes or rotates nothing and does not mark an
installation installed. Changed ownership, readiness, workload shape, resource
versions, protected files or peer certificate leave activation unproved with
fixed, redacted errors.

Tests use the real API boundary, file-backed verifier, TLS server and client
with fake keys and private test files. They prove authentication and refusal
behavior over a package-private owned test connection; Kubernetes topology is
fixture evidence, not a running Pod. The separate isolated Kubernetes 1.37 gate
proves native admitted Pod defaults, not workload execution. Direct activation
requires Pod-network reachability. The internal native forwarding route below
does not require that reachability. Installer CLI, behavioral admission/quiescence
barriers and full fresh, supported-predecessor upgrade/rollback/retain-uninstall
binary CI remain pending.

## Bounded original-Pod native forwarding

Forwarded activation uses the same serving, credential-file, retained-Secret,
peer-certificate and authenticated-response barriers as direct activation. It
opens only the fixed original Pod's `portforward` subresource and port 8443,
after an additional uncached original-UID Pod read. Kubernetes offers no UID
precondition on this subresource: whole serving identity is reobserved after
opening, before inner TLS/bearer transmission, and after authentication. There
is no local listener, arbitrary caller URL/port, reconnect, Pod replacement
fallback or direct-route fallback.

The cluster connection uses frozen static bearer, basic or client-certificate
authentication with verified HTTPS and HTTP/1.1. Configured impersonation,
custom transports/wrappers/dialers and explicit proxies are unsupported on
this native route; it fails before forwarding rather than dropping their
authority or routing behavior. The raw connection is direct, not an
environment-proxy route. The installer must check this capability before any
installation effects. There is one POST upgrade attempt, no redirects or
retrying transport. Upgrade-header parsing has an 8 KiB pre-parser budget and
30-second/context deadline. Exact native protocol, upgrade headers and no HTTP
body framing are required. Rejected bodies are never consumed or reflected.
Prefetched frame bytes remain in the same bounded header reader.

Only the pinned SPDY frame codec is used, not its connection/queue/debug manager.
Before decoder allocation, a wire guard limits DATA payloads to 64 KiB, controls
to 4 KiB, the incoming session to 256 frames/1 MiB, and outgoing wire bytes to
1 MiB. It permits only the two locally opened streams: error ID 1 and data ID 3.
Their sole acknowledgements have empty headers; decoded header count/fields
are additionally capped at 8/256 bytes. Unsolicited streams, extra headers,
duplicate/unopened acknowledgements, nonempty error-stream data, invalid
flags/lengths, resets and GOAWAY terminate with a fixed redacted failure.
Bounded native PINGs are echoed; bounded settings/window controls do not create
streams or queues. This is the reviewed Kubernetes native profile, not a
general-purpose SPDY implementation.

One reader and one fixed 32 KiB writer bridge an internal `net.Pipe`; blocking
provides backpressure without DATA queues. Acknowledgement waits are at most
five seconds and cancellation-aware. The connection lives only for the bounded
activation context. Abort first hard-closes the actual socket (including beneath
TLS), then closes both pipe ends; callers join all owned workers. No protocol
cleanup write, TLS close-notify or SDK acknowledgement waiter can hold abort.

Tests interoperate with the stock native server connection and a real
authenticated HTTPS API over an owned test route, proving both TLS layers and
static auth modes. Negative tests cover original-Pod replacement, malformed
upgrade headers, redirects/errors, resource drift, frame/header amplification,
wire/sequence limits, stalled headers, missing acknowledgements, established
blocked pumps and blocked protocol writes, with joined-worker evidence. A
bounded single-worker fuzz target exercises the pre-parser guard. These are
protocol/activation proofs with fixture Kubernetes topology, not real-kubelet
forwarding or full installer lifecycle certification. The separate closed
target-authentication gate below covers actual kubelet forwarding; the full
isolated binary lifecycle gate remains required before issue #27 is complete.

### Closed authenticated-target checkpoint

`ClusterTargetAuthenticated` implements only `TargetAuthenticated`. Its
constructor binds the engine to its same frozen, native-capable `HTTPAccess`;
callers cannot substitute serving, Secret, URL, dial, port or reconnect providers.
It requires a settled Verifying journal, the exact registered target plan and
operation mode, and repeats original Namespace/journal barriers around forwarded
activation. Success is read-only authenticated identity evidence, not a completed
installation or a claim that the other lifecycle checkpoints passed.

Current retained Secret UIDs, resource versions, protected client/CA files and
TLS leaf identity remain authoritative. A valid same-Secret-UID administrator
rotation and a supported changed-package upgrade/rollback do not reload the
original bootstrap candidate. Stale client files and replacement Secrets fail
before forwarding. Private typed Secret decoding is case-sensitive and rejects
unknown fields and differently cased aliases, including nested metadata fields.

`make test-kind-install-auth` runs both exact checksum-pinned supported patches,
1.35.8 then 1.37.0, in disposable clusters. Signed test-package effects and the
private credential workflow establish original resource identities; real
controller-manager/kubelet observations supply Deployment, ReplicaSet, Pod and
EndpointSlice readiness. The gate then uses the closed provider's fixed original
Pod port-forward and real authenticated HTTPS, not a kubectl forward or injected
dial. Public journal bytes and resource version must remain unchanged.

The fixture deliberately constructs lifecycle stages and omits controller
Deployments. Its package signing key is test-only. This proves the authentication
component against actual kubelets, **not** a fresh installer CLI journey, genuine
predecessor binary upgrade/rollback, controller reconciliation, admission fixture
bootstrap, or retaining uninstall. Those full lifecycle gates remain mandatory.
Only test-owned node/registry containers and image tags are removed, with exact
identity/label checks and verified absence. Private output is not an artifact.
Profiles are serialized; Go children use two processors and a 1 GiB soft heap
limit, the owned Kind node is limited to 3 GiB/two CPUs, and its registry to
128 MiB/half a CPU. These do not hard-limit the shared Docker daemon or BuildKit;
shared-pod runs still require memory monitoring and no concurrent builds.

## Ordered, resumable lifecycle coordinator

The internal coordinator now connects sealed journal transitions to the actual
public effect and private Secret workflows. Each `Step` performs at most one
resource effect or one stage transition. A pending step performs observation-only
recovery and returns without falling through into the next mutation. Missing
original create-UID evidence never permits replay or name/nonce-only adoption.

Fresh install orders all five CRDs, all six policies, all six bindings,
non-workload identities/RBAC/Service, protected credential exports and the two
private Secrets, then both controllers and the API last. Existing target-ready
entries are skipped only after their original live shapes have been checked.
The coordinator does not infer dependency ordering from YAML file order.

Upgrade/rollback/uninstall preserve the active package while quiescing: remove
original API admission first, prove API descendants/endpoints absent, pause
both original controllers, then prove complete runtime absence and cold-data/GC
safety. Upgrade and rollback restore complete target templates and recreate
the API with a new durable original UID. Retaining uninstall removes runtime
Deployments/Service, bindings before roles, and service accounts last; it never
deletes a PVC, retained CRD, policy/binding, Namespace or Secret. Recovery after
settled controller removal proves authoritative absence rather than recreating
or adopting a controller. Same-package reinstall keeps retained credential UIDs
and never generates replacement tokens.

An upgrade/rollback application step selects its first outstanding signed
target locally, without a cluster read or mutation. For a rank-three-or-later
target, it runs the complete **new** behavioral admission matrix once, after
the read-only cold-data, API-absence (when applicable) and CRD checkpoints,
instead of also running that matrix at entry to the same step. A refusal at
one of those earlier observational checkpoints can therefore precede any
matrix run. The final full matrix and all later credential, controller,
runtime, original-journal and effect checks remain mandatory. There is no
cached admission verdict, cross-step reuse, configured-only substitute or
change to the 55 cases. Lower-ranked targets and the no-outstanding-target
stage transition retain the entry matrix. Install/bootstrap, quiescence,
pending recovery, uninstall and completion checkpoints keep their separate
existing obligations. This scheduling change alone does not certify native
timing or signed upgrade completion.

Uninstall proves live runtime-identity admission behavior before withdrawing
the first original RoleBinding or ClusterRoleBinding. After executable runtime
and Services are gone, it fsyncs a protected receipt containing the exact
pre-removal journal and all twelve original policy/binding UID, resource-version
and template-hash witnesses. An observation-only journal CAS latches that
receipt's original revision. Accounts and permissions are not retained merely
to run tests. Later removal, pending-delete recovery and final verification use
the distinct administrator read-only `RetainedAdmission` checkpoint, alongside
fresh cold-data, runtime-absence and retained-credential observations.

The closed HTTP lifecycle uses background DELETE only for an original,
non-retained namespaced Role, RoleBinding or ServiceAccount after retirement.
Foreground GC would require a finalizer UPDATE denied by the retained identity
policy; that policy and its signed artifact remain unchanged. Before the sole
UID/resource-version-preconditioned send, a fresh complete discovery and exact
administrator LIST reviews authorize every unfiltered namespace metadata
collection. The exact original target must be present at its saved UID/RV,
with no observed descendant, including foreign Secrets, Leases, Events and
custom resources. Omitted LIST sources, partial discovery, denied reads,
replacements, live policy drift and protected-receipt replacement refuse
without sending DELETE. The original retirement policy/access core, exact
whole target, journal and pinned receipt close the added read interval.

This is temporal evidence, not a namespace lock: a concurrent child created
after its collection page cannot be excluded atomically. All preceding cold,
runtime-absence and retained-data checks remain mandatory. The public primitive,
instrumented Access implementations and every other resource keep foreground
propagation. There is no timeout fallback, finalizer edit, widened GC policy,
new permission or replay. Reliable acknowledgement still requires independent
actual-absence observation and original-journal settlement; a refused or lost
effect remains pending for observation-only recovery.

Missing/corrupt receipts, changed or unhealthy protections, substituted
inventory, and recreation of removed access objects fail closed. This proves
removal of the installation's own runtime access, not global revocation of
independent administrator grants. The marker cannot be replaced or cleared
mid-operation; it resets only when a completed operation begins its successor.
Monotonic revisions prevent reusing earlier uninstall evidence after reinstall.
No additional signed resources, retention flags, grants or counts are introduced.
Legacy journals omit the new optional marker and retain their canonical bytes;
an already partially withdrawn legacy uninstall without pre-removal evidence
is not retrospectively certified. Older binaries that do not understand the
new marker reject such journals; downgrade compatibility is not implied.

Completion rechecks CRD availability, admission effectiveness, controller
evidence, authenticated target activation, every target-ready inventory hash
and live shape, current CRD storage/conditions and original private Secret UIDs.
Uninstall instead proves exact retained inventory and absence of all runtime
addresses. Prerequisites are checked before every non-pending step so direct
resume does not bypass preflight. The old sealed snapshot and requested new
mode/verified target plan are explicitly separate during operation preflight.
An interrupted operation cannot silently change mode/target or automatically
roll back: supported rollback begins only from a completed installation.

The coordinator currently requires a trusted internal proof-provider seam for
permissions/prerequisites, behavioral admission, full quiescence/cold-safety,
controller descendant evidence and forwarded authentication. There is no
permissive production provider, shell-status fallback or user-configurable
callback. The closed production provider, administrator installer command,
retained-claim recovery output and full isolated package/binary lifecycle CI
are implemented. This coordinator's fixture tests alone do not certify that
composition; the complete exact-commit native gates must pass.

Tests exercise the real journal CAS/effect/private-file/Secret machinery with
fixture Kubernetes/proof providers. They cover ordered install, retaining
uninstall/reinstall, exact signed predecessor upgrade/whole-template rollback,
proof failures and redaction, fresh completion barriers, no-replay recovery,
recovery after one/both controller removals and retained-only verification,
and same-name replacement refusal. These fixtures do not certify real admission
behavior, kubelet forwarding, preservation of running world bytes or executed
predecessor images. Those remain mandatory runtime gates for issue #27.

## Closed cluster prerequisite proof

The production prerequisite foundation uses fixed, bounded version, discovery
and SelfSubjectAccessReview routes over the frozen administrator HTTPS identity.
It requires the exact declared Kubernetes patch and effective version, literal
discovery scope, resource kind/verbs and the exact requested authorization spec.
Only explicit `allowed: true` with no denial/evaluation error proves permission.
Native discovery may omit `apiVersion`; a present version must be literal `v1`.
Nonpersistent authorization responses may include only strictly checked inert
managed-field bookkeeping for the fixed installer manager and exact submitted
spec fieldset. Generic HTTP error codes, metadata and policy-looking messages
are not authorization evidence. Responses are bounded, duplicate/unknown keys
are rejected, error bodies are discarded, and POSTs never retry or redirect.

Permissions are derived from the requested operation and remaining original
inventory, not merely the previous completed mode. Collection CREATE has no
resource-name restriction. Bound lifecycle proof never requests Namespace
CREATE/DELETE, Secret UPDATE/DELETE or PVC DELETE. Retaining reinstall does not
request retained-resource creates; uninstall does not require native forwarding
or already-settled runtime mutations. Closed nonpersistent admission probes
still require Pod/PVC/GameDestroy CREATE authorization; these permissions are
not an authorization to perform persistent probe writes.

`VerifyBootstrap` checks the sealed fresh target, protected TLS/issuance inputs,
native-route capability, exact cluster contract and all fixed public addresses
before the namespace's first write. Every address must be authoritatively absent;
there is no existing-resource adoption. The durable bootstrap receipt remains
the definitive original-UID/no-replay barrier; preflight is not a lock. Bound
resume rechecks the original journal before and after its observations. A saved
durable credential candidate replaces the need to reopen original issuance
certificate/key files, but its CA must still match the protected activation CA.
A missing candidate already used by an inventoried Secret is never regenerated.

Serial isolated API-server tests cover both exact declared patches, native
discovery/authorization response shapes and portforward kind, restricted RBAC
refusal before namespace creation, fresh pre-CRD proof, candidate-backed resume,
CA mismatch and loss of a used candidate. The Linux amd64 1.35.8 fixture uses
checksum-pinned upstream 1.35.8 kube-apiserver with checksum-pinned 1.35.0 envtest
etcd/kubectl, because the reviewed envtest index has no 1.35.8 bundle. It does not
substitute a nearby API-server patch. All fixtures are disposable and downloads
stream to bounded task-owned files instead of allocating archive-sized buffers.

This is not a complete `LifecycleChecks` provider or runtime certification.
Behavioral admission, complete cold/quiescence evidence, actual controller
readiness, integration of all closed checkpoints, administrator installer command,
recovery output and fresh/upgrade/rollback/uninstall binary CI remain required.
Native Pod behavioral probes also require an existing original ServiceAccount.
Fresh install and retaining reinstall now put the signed ServiceAccounts first
within the non-executable dependency rank, behind `AdmissionConfigured` (every
original signed policy/binding and current healthy type-checking). Its original
signed RBAC then uses a separate, non-executable `BootstrapAdmission` gate:
administrator CREATE pairs, all original accounts, cold worlds and complete
namespace workload absence. Services, new credentials and workloads remain
behind full behavioral admission effectiveness. Resuming after one account or
one RBAC resource does not bypass the corresponding repeated barrier.
CREATE probe coverage does not certify DELETE/UPDATE branches;
real lifecycle CI and any applicable live-claim proof must cover those explicitly
without adding PVC deletion authority to ordinary retaining uninstall.

## Closed native CREATE admission proof

`ClusterAdmission.VerifyConfigured` observes all twelve original policies and
bindings against their recorded signed templates, including mixed active/target
inventory during a transition. It requires current policy generation/type-check
status without warnings and refuses missing, replaced, drifted or unhealthy
objects. Configuration alone does not prove behavioral enforcement.

`VerifyCreateProbes` surrounds six fixed positive/negative dry-run CREATE pairs
with repeated original configuration and journal checks. It requires the
inventoried `arcadectl-controller` ServiceAccount's original UID/signed shape
and unchanged resource version before and after the probes; a default, foreign,
missing or recreated account is not substituted. Probe names use fresh bounded
random nonces. Positive worker Pods have one scheduling gate, no authorization
marker or owner, no credential volume/environment, no token automount and the
signed digest-pinned controller image. PVC probes explicitly use an empty
storage class so they cannot request provisioning. Fictional GameDestroy
references have no confirmation and all requests are `dryRun=All`.

Positive responses must preserve the entire independently specified object,
including native initial status, generated metadata, the exact installer field
ownership tree and profile-certified defaults. Sidecars, node assignment,
volumes, annotations, spec/status drift and null-versus-absent structural changes
are refused. Returned metadata is never ownership or desired-shape authority.
Negative responses count only when the inner transport sees the exact native
422 Status for the fixed policy, binding, resource/name and signed validation.
It classifies before stripping raw errors below SDK wrappers. Generic denial,
another cause, an unexpected acceptance, duplicate/malformed/unbounded JSON,
redirect or retry is not evidence. All public errors remain fixed and redacted.

Both exact Kubernetes profiles run the six native pairs with ServiceAccount
admission enabled and verify zero persistent Pod, PVC or GameDestroy effects.
Fixture integration and fault-injection tests exercise original identity/race
barriers, full accepted-shape refusal, no replay and raw-error redaction. These
API-server fixtures have no kubelet or policy-status controller and are not
full runtime lifecycle certification. The partial CREATE proof is deliberately
not a complete `LifecycleChecks.AdmissionEffective` implementation.

## Closed non-executable RBAC bootstrap

Identity-specific admission proof cannot run before an actor has its signed
runtime permissions. `ClusterAdmission.VerifyBootstrap` breaks that dependency
only for original signed Role/ClusterRole/RoleBinding/ClusterRoleBinding effects.
It is a distinct checkpoint, not a weaker meaning of `AdmissionEffective`.
The coordinator enforces Install/Applying, not installed, no pending intent or
access-retirement marker, and either a fresh package or a same-package retaining
reinstall. Upgrade and rollback keep their existing full behavioral barriers.

Every signed ServiceAccount must already have its original journal UID and
exact target shape. Existing signed RBAC must also remain original and exact.
The package's named Services and Deployments must be absent both from inventory
and exact live GETs; a replacement or failed read is not absence. This Service
predicate concerns installation Services, not a claim that every namespace
Service was listed. The sealed observer separately proves complete absence of
all namespace Pods, Jobs, Deployments, ReplicaSets, StatefulSets, DaemonSets,
ReplicationControllers, CronJobs and EndpointSlices, including suspended,
terminal and deleting objects. Cold-world/worker/fence/mount/GC evidence remains
mandatory. No absence is inferred from incomplete or missing collections.

The provider brackets the six administrator CREATE pairs with that complete
absence/cold proof, unchanged world identities, original account versions and
all twelve original healthy protection objects. Fresh bootstrap requires its
managed credential Secrets absent; retaining reinstall preserves only its
inventoried originals, with private SecretWorkflow verification repeated by the
coordinator. It never regenerates retained credentials. Pending RBAC recovery
stays observation-only, after which the next effect repeats the bootstrap gate.

No temporary verifier roles, TokenRequest/impersonation privileges, extra human
Kubernetes accounts or runtime permission expansions are introduced. Full actor
UPDATE/DELETE/subresource proof still gates Services, new Secrets, workloads and
completion. Fixed HTTPS fixtures test the production observer/provider and
fault barriers; they do not certify native policy evaluation, real storage,
kubelet behavior or a complete binary installation lifecycle.

### Closed original software actor access

The private admission factory consumes an explicitly selected existing-admin-
impersonation mode. There is no default mode, TokenRequest, credential fallback,
new permission grant or additional human Kubernetes account. The factory checks
the exact namespace/journal, registered package, all original signed accounts
and RBAC objects, and all twelve original healthy policies/bindings before and
after constructing its three fixed software clients. Missing, replaced or
drifted access is not adopted. Mixed-package access uses the original recorded
signed templates. The admin's existing impersonation right is reviewed against
each exact namespace/account name; it is not guessed from discovery verbs.

Actor credentials and TLS come only from the administrator's already-frozen
configuration. `NewDirectHTTPAccess` explicitly selects direct routing, rejects
caller proxy/dial callbacks and bypasses environment proxies. Observer clients
inherit that same explicit routing; callback-free frozen source configuration
is not passed directly to an environment-proxy-defaulting observer. The CLI's
read-only inspection uses this direct constructor. Actor derivation refuses
pre-existing impersonation, transport/routing wrappers or credential plugins.

Only ordinary-controller Pod/PVC UPDATE and PVC CREATE, destroy-controller Pod/
GameDestroy UPDATE and PVC DELETE, and destroy-admin GameDestroy CREATE/UPDATE
are exposed. Each operation first requires the actor's own exact operation SSAR,
not administrator permission. Pod subresources remain administrator probes:
the runtime actors do not gain those privileges. The factory repeats original
access/policy/journal witnesses around authorization and dry-run requests.
Negative policy/binding/message triples must belong to the witnessed signed
protection set. RBAC 403, a foreign policy or unsigned message is not evidence.

The inner actor wire guard pins the administrator authentication and the exact
single service-account impersonation header, method, URL and body. Groups,
UID/extra impersonation headers, aliases/duplicates, authentication replacement,
context loss and operation/body changes are refused before transmission.
Generic persistent Access methods and general read/discovery requests cannot
use these actor clients. All errors remain fixed and redacted.

HTTPS fixtures cover the complete factory's original-identity/permission/race
barriers and malicious wrappers. Fresh-process non-loopback proxy tests cover
both sealed safety and recovery observer reads. Isolated native API-server
tests use the same closed actor transport and actual operation authorization
on both declared profiles, but do not manufacture policy status or claim the
full factory/provider is certified there. The durable state/fence and native
storage-candidate evidence below are additional foundations. Production fixture
effects, whole named accepted shapes, cleanup/recovery and complete lifecycle
checkpoint composition have separate implemented gates; this factory's tests
alone do not certify those gates.

### Durable inert-fixture intent and installer fence

A private fixed-catalog WAL binds its exact original sealed namespace journal
and resource version to one random run and ten reviewed recipe slots: three
suspended Jobs and their gated worker Pods, one plain gated Pod, retained/plain
synthetic PVCs and an already-cancelled GameDestroy. This is identity/state
bookkeeping, **not permission, fixture construction or native effect proof**.
No raw objects, credentials, private paths or caller-selected recipes are stored.
Fixtures are not inserted into ordinary installation inventory or its pending
effect; those remain restricted to signed package resources.

Protected exclusive creation, fsynced compare-and-swap updates, file-identity
checks and one cooperative WAL lock enforce the state sequence. A CREATE-attempt
intent must be durable before a future persistent request. Its acknowledgement
UID may be pinned only by the same in-process attempt capability, never by
resuming an unknown attempt or finding a matching name/nonce. Acknowledged UIDs
cannot be replaced. Cleanup records the observed canonical positive resource
version, cannot reset for replay and requires worker Pod absence before Job
deletion. Strict canonical decoding and original-journal resume comparison also
reject contradictory owner states, UID gaps/duplicates, foreign journal/package/
namespace data and extras.

Any active WAL fences ordinary public/private effects, lifecycle transitions
and pending installer recovery before even an injected proof provider runs.
Malformed, unreadable and terminal-but-unretired files also block. The future
closed provider must independently observe original identity, whole allowed
shape and actual absence, archive evidence and retire the exact active file.
The private transport below supplies once-only fixture effects, but no public
provider or retirement path exists; a terminal WAL alone cannot bypass those
missing proofs. Cooperative local locking and these
temporal checks are not an atomic cluster lock or fresh behavioral evidence.

### Closed inert-fixture recipes

A separate private pure constructor derives every object from that canonical
WAL, its registered signed target plan and a fixed slot. It accepts no caller
objects, images, account names, fragments or addresses. Returned objects are
defensive constructions, not configuration stored for later effects. Worker
Pods reuse the restricted signed-image defaults with one scheduling gate, no
token automount, mounts, environment, sidecars or node assignment. Their Job
UID must already be durably acknowledged; a missing or unknown create outcome
cannot supply an owner by matching a live name.

Jobs have both suspension and zero parallelism, with an explicit manual selector
matching only their unique template label. Separately created probe Pods omit
that label and have a **non-controlling** original Job UID owner reference.
Matching controlling children can be deleted during suspension; mismatching
controlling children can have ownership released. The pinned
[1.35.8 Job controller](https://github.com/kubernetes/kubernetes/blob/v1.35.8/pkg/controller/job/job_controller.go)
and [1.37.0 Job controller](https://github.com/kubernetes/kubernetes/blob/v1.37.0/pkg/controller/job/job_controller.go)
must instead leave this recipe intact. The disposable native test requires
real controller-observed suspension and unchanged manual Pod ownership/specs
through a thirty-second window, no node assignment or extra probe Pods, and
both dry-run/persistent specs equal to the closed constructor. A plain Pod has
a separate gate and no worker label or owner. PVCs use the non-binding synthetic
recipe described below.

The GameDestroy fixture is born `cancelRequested: true`, has the original
destroy-admin audit annotation and entirely fictional run-derived target
references/data identity, distinct from the retained fixture. It has no
confirmation, backup/repository references, status or deletion journal. That
object alone cannot establish changed-spec unsafe UPDATE behavior: cancellation
cannot be cleared, and the other target/mode/reference fields are immutable.
A private pure recipe and separate whole-result validator now describe only
the original slot's `Cancelled` status with its run-derived challenge, fixed
already-expired preview and fixture-only guidance. The ordinary validator still
rejects every GameDestroy status. This pure component permits no status write
and never persists a confirmation; the separately guarded private transport is
described below. Its exact status fieldset is schema-derived and must pass both
native profiles rather than merely typed/schema validation. The destroy controller must remain
independently cold: terminal cancellation alone does not prevent finalizer or
worker/lease cleanup effects.

An optional protected receipt preserves exact canonical legacy v1 bytes when
absent. Seed intent requires all ten native original acknowledgements; while
attempted, every entry transition, including cleanup, is blocked. Separate
instance-local send/ACK capabilities cannot revive on reload, and ACK requires
consumed send capability plus a distinct canonical result RV. Receipt changes
cannot accompany entry changes or reset/reseed; an acknowledged receipt remains
immutable throughout otherwise-valid original UID/RV cleanup. Document/body
drift and protected-file replacement also fail closed. These are state-machine
primitives, not reliable native ACK, recovery settlement or
cleanup authorization. The active WAL fence remains in effect.

The private status transport derives only the original slot9 named `/status`
PUT from the closed constructor, original UID and intent RV. It independently
requires that exact named status UPDATE discovery/SSAR for the frozen original
install administrator; missing rights refuse, with no new grant, token or
impersonation fallback. The wire first proves the actual absent-status original
whole body at the intent RV. Shared-ledger serialization, single-send capability
consumption before any possible request, fixed manager/Strict validation and
below-wrapper request guards prevent generic mutation or replay.

A bounded strict native response with the original UID and distinct canonical RV
is durably acknowledged before any post-request witness, wrapper error or whole-
shape refusal. An unknown response remains attempted and fenced; later GET,
client reconstruction, reload and guessed acknowledgement cannot repair or
resend it. Successful return additionally requires the exact complete seeded
shape and unchanged original witnesses. No CREATE UID capability is supplied.
This component does not itself establish coldness or cleanup authority.

The disposable native proof separately requires absent application controllers
and only the exact synthetic GameDestroy among domain objects, with no leases.
After seeding, only a dry-run main-resource UPDATE adds the run challenge while
retaining cancellation, fictional target, audit identity and exact status.
A separate pure whole validator permits only that confirmed-spec/fieldset and
generation delta; it checks main/status managed-field roles and native ordering
for same-second or later-second timestamps before private normalization.
The native proof deliberately crosses a whole-second boundary, pairs distinct-
admin acceptance with exact original unsafe-policy/controller denial, and
uncached-observes the entire unchanged persistent original after every dry-run.
No confirmation is persisted. These controls must pass both exact native
profiles; CRD/CEL, RBAC or status-subresource acceptance alone is not evidence
for the signed unsafe admission policy, which matches the main resource rather
than `/status`. Fresh test-cluster cold scans are not a production cold provider.
Both exact supported profiles exercise this sequence in the native authentication
gate, including original UID/RV cleanup and actual absence. This is native
component evidence, not signed-binary install/upgrade/rollback/uninstall acceptance.

The disposable native test now uses the same engine's original direct transport,
sealed actor/policy witnesses and private ledger-bound wire for whole-validated
dry-run CREATE and persistent CREATE/GET/DELETE on both exact profiles. The
normal SDK supplies only limited test-owned descendant observations. These tests are
not production fixture permission, observation-only recovery or WAL retirement.
The private whole-result validator below checks dry-run, ACK and stable bodies.
Test cleanup enumerates durable
acknowledgements even after post-ACK refusal, uses original UID/fresh RV
preconditions and requires actual absence. Unknown CREATE blocks cleanup
transitions and no Job is removed before its worker's absence is proved;
exact owned-cluster teardown remains an independent fallback.
Unknown status seeding also blocks every cleanup transition. A seeded original
requires its complete exact seeded shape and acknowledged RV before test
cleanup; seed ACK alone is not inertness proof or permission to delete.
The already-cancelled synthetic leaf uses background deletion only within that
fresh exclusively owned cluster, with no finalizers/owners or observed
application/runtime descendants and no deployed application controller.
Those limited collection checks are not universal GC closure or production
cleanup authorization. The observed foreground deletion timeout is not treated
as proof of a specific discovery or permission failure.
The active test WAL remains fenced even after test cleanup. No ordinary effect
or cold/runtime proof ignores its fixtures or considers this run complete.

### Private ledger-bound transport checkpoint

The private fixture transport consumes an instance-local, once-only send
capability after a durable CREATE/DELETE intent. All clients sharing the ledger
serialize wire operations; the closed provider still owns WAL transitions and
close serially. Loading a ledger or rebuilding a client cannot recreate a send
capability. GET observes the fixed address without adopting unknown CREATE UIDs,
resetting attempts or converting DELETE acknowledgements into absence.

The closed preview operation derives the next Planned recipe and original
CREATE actor, checks original witnesses/discovery/exact CREATE SSAR, and sends
one guarded POST with exactly `dryRun=All`, the fixed installer field manager
and Strict validation. It refuses pending effects, cleanup, skipped slots and
leftover ACK/send capabilities. A complete strict reply must pass whole dry-run
shape validation and unchanged original witnesses before a copy is returned.
Preview UIDs never become acknowledgements; neither acceptance nor refusal
changes the protected WAL, restores a capability or authorizes persistent
CREATE. Native tests observe exact-address absence before and after preview.

Routes, objects and software actors are derived from the ten fixed slots.
The original administrator creates ordinary inert fixtures; the original
destroy-admin creates the born-cancelled GameDestroy; retained synthetic PVC
cleanup selects the original destroy-controller. These use the original frozen
admin transport and already-held impersonation rights, not new tokens/grants.
Discovery, exact-operation SSARs, unchanged original journal/account/RBAC/policy
witnesses and protected WAL bytes surround every operation. Private clients
reject general Access use, arbitrary methods, changed routes/bodies/identities,
replay-enabling headers, retries and redirects.

Bounded strict native JSON with the exact CREATE status/address and canonical
nonzero native UID supplies a reliable acknowledgement. That UID is fsynced
before post-request witness/refusal checks, including an outer transport error.
Malformed identity remains unknown; later GET cannot repair it. All native
response bodies, headers and trailers are captured/sanitized below wrappers.
DELETE derives original UID and journaled fresh RV preconditions, leaves the
attempt unresolved until independently observed actual absence, and never
resends after a lost response, post-witness refusal, client rebuild or restart.

This is a private transport component with fake-credential HTTPS regression
tests, **not a production permission boundary or full provider**. No public
entrypoint invokes it. Complete cold/runtime absence, integration of whole-
result/descendant checks before effects, observation-only
recovery and WAL retirement remain necessary. Native recipe evidence above
certifies this private transport in an exclusively owned test cluster, not
those missing production checks or the complete installation lifecycle.

A test-only, off-by-default diagnostic can privately capture the fixed synthetic
fixtures' native metadata/status after original UID and desired-shape checks.
It requires an existing protected directory, creates private files without
overwrite and excludes executable specs, credentials and general observations.
The captures are not uploaded as CI artifacts, are not fixture authority and
do not substitute for whole-result validation or complete provider authority.

### Closed whole-fixture result validation

A private pure validator derives desired configuration only from the fixed-slot
recipe and registered signed plan. Dry-run bodies require a Planned slot, a
native generated UUID and no RV; that UUID never supplies durable ownership.
ACK and stable-live bodies require an Original slot, its durably acknowledged
UUID and canonical positive RV. Pending effects cannot be repaired by a body.

Strict typed decoding plus exact raw top-level/spec/metadata/status equality
reject extra/null/zero fields, altered owners/gates, execution and volume binding.
Only fixed installer fieldsets and status-correlated native controller
bookkeeping are allowed. Job ACK status is empty; stable status is suspended-
only with zero ready/terminating counts and no terminated Pod UIDs. Synthetic
PVC status is initially Pending and stably Lost, with the exact protection
finalizer. Pods remain gated Pending/BestEffort. GameDestroy has **absent**
status only at this application-controller-cold checkpoint, not an arbitrary
Cancelled runtime status.

Timestamps require canonical UTC seconds, bounded nonzero RFC3339 years and
the observation ceiling. Old original times remain valid after protected
ledger reload. Manager strings and canonical RVs are shape bookkeeping, not
actor identity or freshness. The provider must separately prove uncached wire
observations, current original journal/access/policy/cold barriers and complete
descendants. This validator changes no WAL, restores no send capability and
retires no fence; it grants no cleanup or complete-provider authority.

The native test applies these checks before CREATE, after durable ACK, throughout
bounded convergence/stability and before original UID/RV cleanup intent. Ordinary
race regressions cover both profiles/all slots/phases, mutated fields and times,
replacement rejection, absent-vs-null status, pending deletion and protected
reload without capability revival.

Private opt-in activation diagnostics record only the first fixed refusal stage
of the SAME attempt: serving reads versus fingerprint drift and credential-
binding reads versus drift. No errors/bodies/identities/credentials are retained.
Public errors and TLS/bearer/fingerprint/connection guards remain unchanged; no
authentication retry is added. These diagnostics cannot retroactively explain
an earlier refusal without captured stage evidence.

### Native non-binding storage-candidate evidence

The existing isolated native-authentication Kind test additionally checks a
synthetic storage recipe on both exact declared Kubernetes profiles. It never
reads an external kubeconfig or uses real worlds/shared storage. An empty
storage class alone prevents dynamic default-class provisioning, **not static
or prebound volume binding**; selectors alone do not close prebinding either.

The candidate explicitly sets `pv.kubernetes.io/bind-completed: yes`, leaves
`spec.volumeName` empty and fixes the empty storage class. The pinned
[1.35.8 PV controller](https://github.com/kubernetes/kubernetes/blob/v1.35.8/pkg/controller/volume/persistentvolume/pv_controller.go)
and [1.37.0 PV controller](https://github.com/kubernetes/kubernetes/blob/v1.37.0/pkg/controller/volume/persistentvolume/pv_controller.go)
route that synthetic shape to `ClaimLost` without binding or provisioning.
**Never set this annotation on a real claim or treat it as ownership evidence.**

Actual running controllers must bind a separate positive-control claim while
plain/retained inert claims converge to `Lost`. Matching available/prebound
static PVs exist before those claims. Explicit PVC/PV update events and a
40-second observation window exercise both controller directions and more than
two declared-profile default binder sync periods. Throughout, original claim
UIDs, desired specs and retained labels stay fixed; available/prebound PV specs
stay unchanged and the complete owned-cluster PV set gains no unexpected PV.
The retained `Lost` claim must still yield the exact signed administrator DELETE
denial and an unchanged whole raw reread. Exact acknowledged-UID/fresh-RV cleanup
uses the original dedicated destroy account for the retained synthetic claim,
then waits for actual claim/PV absence. Test PVs use `Retain`; no fixture Pod
mounts their host paths or creates/writes those paths.

This certifies a test-owned candidate on these two standard controller profiles,
not arbitrary external provisioners, production fixture adoption/cleanup,
physical CSI behavior or complete installer lifecycle. Production fixture
transport and whole-result checking must use the durable original-identity
provider; the native test does not bypass that requirement.

### Named dry-run transport and native operation evidence

The private admission transport also has a closed operation set: named PUT for
Pod/PVC/GameDestroy, PUT for Pod `ephemeralcontainers` and `resize`, and named
PVC DELETE. Named operations require the original nonempty UID and canonical
positive-decimal uint64 resource version used by both exact native profiles.
Zero (including zero-padded forms) is refused before the wire: it selects an
unconditional native UPDATE, not a pinned old object. Native conflict tests use
a different positive version and independently require HTTP 409, rather than
counting a changed result version as precondition enforcement.
The operations accept only native HTTP 200 and the same resource identity, never
201/202, a generic Success Status, 404/409, another policy denial or a retry.
The transport validates identity, not the complete accepted defaulted shape;
the production provider independently checks that shape and brackets all probes
with original-object, policy, account and journal barriers. These checks still
require the complete native certification, not just transport-test success.

DELETE constructs a fixed `DeleteOptions` body containing `dryRun: [All]` and
both original UID/resource-version preconditions. Kubernetes does not decode
query options when this body is present, so a URL-only dry-run is insufficient.
No propagation, grace, orphan or unsafe-delete option is exposed. Before the
wire, the inner transport checks the entire fixed method, URL/Host, query,
body and JSON headers against the request-bound witness. Context loss, operation
substitution, wrapper mutation and replay are refused. Native errors are
classified privately, then their body, status text, trailers and header
parameters are sanitized before outer SDK wrappers can observe them.

Both exact profiles certify unchanged named UPDATE acceptance, worker image,
gate and authorization-marker denials, worker subresource denials paired with
non-worker subresource acceptance, retained-PVC label/marker-change/marker-removal/DELETE denials,
non-world PVC DELETE acceptance, and unsafe-destroy spec/audit-identity denials.
Every operation rereads and compares the entire unchanged persistent fixture.
Worker Pods have actual original Job owners, one scheduling gate and no token
automount. Their test-owned Jobs are suspended with parallelism zero; PVCs use
an empty storage class. The same closed actor wire transport additionally
certifies correct/wrong-actor worker gate authorization, ordinary-controller
restore-candidate CREATE and cold-marker change/removal, dedicated-controller
retained-PVC dry-run DELETE, and distinct-admin unsafe CREATE/UPDATE with paired
audit/spec denials. Unsafe CREATE has an independently closed native fieldset
for its exact audit annotation and no backup/repository references. Setup remains
test-owned; no fixture is a real world or evidence of production cleanup.

This is API-server transport evidence, not an installer fixture lifecycle or
complete `AdmissionEffective` implementation. Production temporary-fixture
ownership/recovery/cleanup and whole named-result validation remain required.
The private factory's operation-specific authorization and unchanged original
policy/account/journal witnesses do not substitute for that fixture lifecycle.
The prerequisite contract does not silently gain administrator PVC DELETE,
additional UPDATE or Pod subresource privileges. No scheduler, kubelet, real
world destruction or binary installation lifecycle is certified here.

Final uninstall uses the approved pre-removal behavior/durable-evidence and
post-removal administrator-observation split described above. It does not run
live actor probes after their permissions/accounts are removed. Original
accounts are never silently retained, recreated or adopted. Fresh-bootstrap
behavioral authorization, production fixture lifecycle and the complete closed
lifecycle-provider composition have separate mandatory native gates; this
retirement checkpoint alone is not full install/upgrade/rollback/uninstall acceptance.

## Original CRD discovery and bound safety reads

`ClusterPrerequisites.VerifyCRDs` combines every original inventoried CRD's
recorded signed template with its original UID, native establishment/storage
state and identical signed target conversion/schema contract. It requires all
five retained CRDs and actual exact-version custom-resource discovery for every
derived operation permission, including all five collection reads and the
GameDestroy CREATE probe. Another pass requires unchanged original CRD UIDs,
resource versions and template hashes across discovery. Original Namespace and
sealed journal checks bracket the gate. Discovery alone cannot adopt CRDs or
replace the signed storage/conversion checks; this is not an atomic cluster lock.

The private observer bridge derives read clients from the mutation access's
frozen cluster/static credential identity, not a separately reopened kubeconfig.
Caller changes to TLS bytes, impersonation groups/extras, token files or host
configuration do not redirect or refresh that identity. Complete unfiltered
reads and metadata-only recursive owner evidence must retain the supplied
sealed original journal's exact anchor, resource version and bytes. Changed,
replaced or stale journal/Namespace observations are discarded in full.

Metadata sanitation and raw error suppression occur below supplied wrappers
and SDK logging. Public response syntax rejects duplicate keys, invalid UTF-8,
trailing JSON and excessive depth/node counts before SDK decoding; conversion
to typed safety objects and metadata uses case-sensitive strict decoding.
Unknown fields or capitalization aliases cannot silently become safety state.
Only fixed JSON content type/status and no raw headers/trailers reach wrappers.

Native API-server fixtures on both declared profiles cover CRD establishment,
served discovery and the same-cluster read bridge, including populated gated
Pod and no-provisioning PVC reads. They do not provide a kubelet or physical
storage. Neither the bridge nor an empty/settled observation proves coldness:
exact current claim identity/binding, detached storage, workload templates that
could remount claims, API/controller descendants and endpoints, actual runtime
readiness and full lifecycle CI remain separate required obligations.

### Bound current-world and cold-storage checkpoint

The separate `ClusterCold` checkpoint now combines the sealed same-identity
observer with pure cold-data validation. The observer also reads complete
namespace Deployment, ReplicaSet, StatefulSet, DaemonSet, ReplicationController
and CronJob lists, plus the complete cluster VolumeAttachment list. Failure of
any of these reads discards the entire observation; copies do not alias callers.

Every live namespace PVC is retained, including unlabeled claims outside domain
history. A current stopped GameServer must resolve the complete selected adapter
path set through the platform planner, with exact claim UIDs, durable identity
labels and bound-world observations. Status-only active-data switches do not
escape validation just because the GameServer generation stayed unchanged.
Only never-observed generated Pending data can lack a bound-world receipt;
explicit selections and previously observed worlds cannot use that exception.
Historical operation references may outlive their PVCs, but remain conservative
future-mount signals rather than authority to adopt replacements.

Bound claims require exact UID-to-PV binding, nondeleting ownerless backing
PVs, matching class/mode, covering access modes and positive observed capacity.
An increased capacity request is not mistaken for new data identity or loss of
coldness while the stopped world's older capacity remains bound. Named PV GETs
are derived from namespace claims and global attachment sources, individually
discovery/SSAR-authorized and bounded. No PV LIST, wildcard read or PVC/PV delete
authority is introduced. The declared CSI storage prerequisite supplies exact
physical `(driver, volumeHandle)` identity: a differently named PV or translated
inline attachment cannot hide an alias. Matching attachment intent is refused
until absent, including pending, false-attached, deleting and error states.
Well-formed distinct CSI sources remain unrelated; missing, ambiguous or
uncomparable source evidence fails closed.

Pods and every collected builtin workload template are checked for retained
mounts and broad data-worker signals, regardless of completion, suspension,
termination or zero replicas. StatefulSet claim-template names and generic
ephemeral claim names are included. The checkpoint repeats complete observations
and protected server/claim/PV identity, bracketing them with the original signed
policy UID/spec/resource-version evidence and original namespace journal.
Harmless leader renewals and independently proved unrelated attachment changes
are not protected world identity.

This is read-only cold-data evidence, not a cluster lock, storage provisioner,
admission-behavior receipt, runtime-stop fallback or full `LifecycleChecks`
provider. Unit/HTTPS fixtures do not certify physical CSI detachment, real
kubelet operation or full binary install/upgrade/rollback/uninstall. Complete
API/controller quiescence, the remaining admission branches, retained recovery
guidance and actual isolated lifecycle CI remain required before issue #27 can
be delivered.

### Bound API/controller shutdown checkpoint

The separate read-only `ClusterQuiescence` implements `APIStopped` and
`RuntimeStopped`, not controller availability or the full lifecycle provider.
The sealed observer now also collects the complete unfiltered namespace
EndpointSlice list, within the existing whole-observation byte/pagination and
original-journal barriers. An unavailable page or case-aliased/unknown typed
field cannot become absence evidence.

API shutdown requires both an absent settled API Deployment inventory entry
and an exact-name NotFound read, plus complete absence of its executable
descendants and alternate builtin workload templates. Original API Service
UID/spec evidence binds any surviving empty EndpointSlices. Native portless
placeholders and just-drained original HTTPS slices are allowed; unready,
terminating or otherwise nonempty slices are not absence. Service replacement,
malformed original-UID ownership and stale descendants fail closed.

Full runtime shutdown additionally requires both original signed zero-replica
controller Deployments, their current observed generation and zero counters,
and no related Pods, including terminal or deleting Pods. Missing controllers
are allowed only after settled retaining-uninstall removal, never recreated or
adopted. Reserved names, owner UIDs/names, family labels, ServiceAccount aliases,
image repositories and API Secret references are independent refusal signals.
Shared and tagged image repositories remain supported: the API-only checkpoint
can distinguish an original whole signed controller Pod/RS/Deployment chain,
including an unscheduled Pending Pod, from a repository-only orphan signal.
The authenticated serving path still requires a scheduled original Pod.

Kubernetes retains ten ReplicaSet revisions while executable package trust is
bounded to three packages. Historical zero sets can therefore be certified as
inert without claiming unavailable historical signatures: exact original live
parent UID/owner/selector/hash derivatives, bounded native-shaped annotations,
current zero status and complete related-Pod absence are required. A deleted
parent's sets cannot qualify as inert and always block full runtime shutdown.
The API-only checkpoint may ignore independently unrelated controller history.
Historical payloads cannot authorize execution or
adoption; only exact whole signed controller-template equality can authorize a
controller exception from the journal's active/target/previous package set.
This lets recovery pause a signed predecessor still running after a failed
target rollout, without admitting unknown or unreferenced historical execution.
Target readiness remains a separate exact-target obligation.
Independent ColdSafety still scans every old
template for workers and remounts, regardless of zero replicas.

Ownership closure is precomputed over the complete observed metadata graph
before runtime classification. Object UIDs and every owner reference count,
independently of list order or owner flags/kind. A renamed nested set or an
indirect descendant through a Job or recursively observed metadata owner cannot
hide ahead of its parent in a list.

Repeated whole observations and original runtime identity/read-shape witnesses
surround the check. This is not a cluster lock or an effect. HTTPS fixtures cover
race/refusal boundaries; exact 1.35.8/1.37.0 isolated API-server fixtures cover
native zero-state objects, portless placeholders and genuinely admitted Pending
controller Pods with ServiceAccount admission enabled. Seeded fixture status is
not controller-manager/kubelet shutdown evidence. Actual target availability,
all admission branches, complete binary lifecycle/recovery output and isolated
fresh/predecessor upgrade/rollback/uninstall CI remain delivery requirements.

### Bound target-controller availability checkpoint

The separate read-only `ClusterControllers` implements only
`ControllersAvailable`, in Applying and Verifying. Both original ServiceAccounts
and Deployments must match the exact signed target package and their original
inventory UIDs. During rollback the target is the older approved package, not
the still-active newer package; neither the active package nor shutdown's
signed-predecessor exception can substitute for target readiness.

Complete unfiltered workload observations establish the actual
Pod-to-ReplicaSet-to-original-Deployment chains. Native selection chooses the
oldest whole-template-matching set, with name tie-breaking; matching ignores
only the hash label and the reviewed ServiceAccount alias normalization.
The selected set must have current one-replica readiness counters, original
owner/selector/hash derivatives and native controller desired/max annotations
of `1/2`. Every other related set, including older matching revisions, must be
inert with no related Pods. Exactly one scheduled Running, Ready,
whole-template-derived Pod is required for each selected set. Extra, orphaned,
terminal, deleting, altered or stale descendants are refused.

Classification follows original and derivative UIDs, all owner references,
reserved family names/labels/selectors and both ServiceAccount aliases, across
outer and nested workload metadata/specs. Transitive UID closure is independent
of list order and includes recursively observed metadata owners. Any related
alternate builtin workload is refused, including zero/suspended templates.
Repository equality alone is deliberately not controller identity: an active
API or domain worker can share the repository without becoming a controller
descendant. Availability neither authorizes those siblings nor certifies their
shape. It does not replace ColdSafety's broader no-worker/remount obligation,
prove namespace-wide runtime absence or exclusive credential authority.

Two complete observations and unchanged relevant account/controller/set/Pod
witnesses are bracketed by the original Namespace/journal barriers. Unrelated
runtime and leader-lease churn is not target controller identity. These are
temporal reads, not an atomic lock. Exact 1.35.8/1.37.0 API-server fixtures admit
the scheduled controller Pod shapes and distinguish unready/old executable
sets from seeded target-ready topology; scheduling and Ready counters are
explicit test-admin inputs. They do not certify a real scheduler, kubelet,
controller-manager, leader acquisition or successful reconciliation. The
complete provider, remaining admission branches, authenticated-target integration,
installer/recovery command and actual binary lifecycle CI remain required.

### Private installer CPU-prefix diagnostics

Except for current transition upgrade, the signed-binary test harness requests
one fixed 30-second CPU-profile prefix from the current executable through a
private, sealed descriptor protocol.
This is separately identified from the legacy full-command capture; their
control purposes, framing and summary versions are not interchangeable. No
installer flag, environment setting, HTTP endpoint or installation authority
is added. Historical executables receive no diagnostic descriptors.

The timer and normal command exit share exactly one owned profiler finalization,
bounded nonblocking flush and descriptor cleanup. Scheduling and profiler
conversion may overshoot the requested window: the validated profile's actual
duration is distinct from the requested 30 seconds, not capped or invented.
Existing compressed/decoded byte, parser-work and privacy limits remain;
unavailable profiles never fall back to raw output or partial attribution.
Signal-terminated commands conservatively remain capture-incomplete, even if
their prefix was already flushed. Profiling never replaces command exit status.

Version-three summary rows explicitly mean current-child prefix only. They
cannot describe whole-command CPU, later admission work, sleep/network wait,
an underlying failure cause or a runtime performance cure. Early prefixes can
mostly reflect startup/package work and may still exceed a parser limit.
They do not relax any live ownership, authorization, admission, data-retention,
recovery or deadline gate.

### Private first-upgrade-matrix CPU window

Current transition upgrade instead requests a separately framed, once-only
deferred capture. The child recognizes and owns its sealed descriptors before
opening input files, but starts profiling only after successful original-fixture
setup in the first admission matrix whose validated lifecycle mode is Upgrade.
Only the actual parsed `upgrade` command carries that concrete diagnostic
handle; `resume`, even of an Upgrade journal, does not. All subsequent drivers
share the spent claim and cannot start or stop another driver's capture.

Stop is requested at the earliest of the fixed requested 30 seconds, that
matrix invocation returning (including its final checks), or command exit.
Matrix return requests asynchronous finalization without joining conversion or
flush under the matrix mutex. Command exit joins the same finalizer. Actual
sampled duration may overshoot; conversion/flush may overlap later work. These
are process-wide samples from one source-defined interval, not matrix-thread
exclusive cost, every admission pass, the eventual slowest invocation, the
failed operand, an underlying cause, or a performance cure.

The initial version-four rows identify scope
`same-attempt-current-child-first-upgrade-matrix-window-only`, fixed trigger
`first-current-upgrade-matrix-entry`, requested ordinal `1` and requested
capture `30000000000` nanoseconds. Reaching command exit without reaching the
trigger emits a distinct, exact not-started envelope, with no CPU data or
invented duration. Failed profiler start is capture-incomplete and never stops
another profiler. A signal-terminated child remains capture-incomplete even
if a complete frame arrived. The raw 8 MiB profile cap, bounded nonblocking
flush/drain, privacy/parser limits and unchanged installer output/result remain
mandatory. Full, prefix and matrix protocols cannot cross-decode. No command
flag, environment selector, installation effect, case, rate or deadline changes.

### Matrix-only numeric classification (v5)

Current source emits `installer-child-cpu-summary-v5` for the independently
selected current transition `upgrade`, with fixed classification
`matrix-cpu-categories-v1`. This changes only the parent's numeric projection
of the same first-matrix profile. The child descriptor protocol, once-only
trigger, requested interval, raw frame, exit gates, not-started semantics and
all parser/privacy/work bounds are unchanged. Version-four records and their
validators remain historical evidence; they cannot be reclassified from their
aggregates or used as a fallback for current v5 output.

The separate matrix summary type permits exactly sixteen literal groups:
`apimachinery`, `client-go`, `hash`, `http`, `installengine`, `io-syscall`,
`json`, `other`, `package-state`, `proof-contract`, `proof-observe`, `reflect`,
`runtime`, `runtime-gc`, `tls` and `unresolved`. It retains the sixteen-bucket
limit and exact numeric accounting. Reviewed package-qualified prefixes map
SHA256 implementations to `hash`, reflection to `reflect`, canonical JSON to
`json`, contract code to `proof-contract`, observation/safety code to
`proof-observe`, and state/baseline/render code to `package-state`. Unknown and
lookalike package names remain `other`. No symbol suffix, filename, address,
label or other observed string is emitted. `io-syscall` also includes network
and other uses of OS/IO/syscall helpers: it is not proof-file-exclusive.
`runtime-gc` includes allocation helpers, not exclusively collection.

Flat buckets partition the sampled CPU; cumulative buckets count a category
once per sample and overlap, so they must not be summed. Actual profile duration
is not clamped to the requested interval. These categories do not identify a
failed operand, measure sleep, establish late/whole-command cost or prove a
performance cure. Other current commands keep the unchanged v3 prefix
vocabulary and serializer. Historical binaries still receive no descriptors.
The harness chooses its parser from the fixed invocation context, never from
whichever record version parses. Strict external validation must likewise bind
the new source, expected invocation, format and classification before accepting
numeric data; it must not reinterpret old packets or widen the legacy schema.

# Second-game neutrality evidence and remaining proof

This is the fast-test part of #34. It proves that the reviewed adapter data can
use the current generic planner and selected real reconciler paths. It does
**not** prove a playable Seven Days to Die lifecycle, actual backup/recovery,
remote authorization, native Kubernetes behavior or an exact-candidate hosted
CI result. Those remain blocked by the experimental image/integration gates in
[the adapter record](seven-days-to-die.md). No production controller code was
changed to accommodate the game.

## Checked resource comparison

`TestGeneratedResourcesAndReportsDifferOnlyByTypedData` runs one shared kit for
Factorio, synthetic and Seven Days to Die, then compares complete planned
resources after checking and normalizing only declared adapter data. There are
no golden manifests to re-bless.

| Property | Factorio | Synthetic | Seven Days to Die |
| --- | --- | --- | --- |
| Contract / revision in these fixtures | 1.0 / 1 | 1.0 / 1 | 1.0 / 1 |
| Owned runtime resources | 1 ConfigMap, 1 Deployment, 1 Service | Same | Same |
| Retained PVCs / owner references | 1 / none | 1 / none | 1 / none |
| Player transport tuples | UDP 34197 | TCP 8080 | TCP/UDP 26900, UDP 26901/26902 |
| Static configuration files | 1 JSON | 3 text | 1 XML |
| Retained root | `/factorio` | `/srv/world` | `/srv/sevendays` |
| UID/GID/FSGroup | 845 | 65532 | 1000 |
| Fixed readiness mode | PrivateExec | Player TCP | Player TCP, unverified at runtime |
| Credential injection | None | None | None |
| New exact-candidate kit report without lifecycle artifacts | Experimental | Experimental | Experimental |

Normalization verifies image repository/digest, exact player-port tuples,
persistent path/claim naming, static materializer arguments, configuration
bytes/hash and runtime identity against each definition before substituting
comparison values. Readiness is checked against the complete fixed probe shape.
All remaining fields participate in deep comparison: recreate strategy,
non-root/security settings, Service behavior, exact ownership, retained-data
identity, resource bounds, materializer implementation and mounts. Independent
corruption tests ensure normalization preserves a host-network grant, rolling
update strategy, a PVC owner and publish-before-ready Service behavior as real
differences. Matching reports use the same kit version, state, ordered checks
and evidence rules, with only adapter identity/repository normalized.

Fixture digests and version metadata are synthetic/unknown and have no registry
or release authority. Existing Factorio certification history is not converted
into a new supported report for an untested platform SHA.

## Production source scan

`TestPlatformAndControllerContainNoGameAssumptions` walks every production Go
source below `internal/platform` and `internal/controller`, including files
behind build tags. It inspects parsed identifiers, decoded string literals,
semantic integer literals and all comments for known game identifiers, image/
path vocabulary, private protocol names and distinctive ports. Adversarial
examples include a game-ID switch, camel-case protocol identifiers, escaped
strings, hexadecimal/underscored port numbers and a detached comment. Safe
examples include `strconv`, `OperationServerConfigure` and an unrelated larger
integer. Syntax/read failures fail the scan, and a minimum file count detects an
accidentally empty traversal.

This is a regression detector, not a formal proof against deliberate obfuscation
or every future game. Known vocabulary must evolve when adapters are added.
Typed data review and complete resource/lifecycle evidence remain necessary.
The earlier platform-only scan remains unchanged.

## Mixed-namespace real reconciler checks

`mixed_reconcile_test.go` invokes the actual `GameServerReconciler`, real catalog,
real planner and actual adapter renderers. Only the Kubernetes client store is
in memory. No reconciler method is replaced, and no server-side-apply emulator
or interceptor is used. These tests exercise bounded stop/refusal transitions:

- same-named servers with distinct UIDs in separate namespaces stop through the
  same code, retain both ownerless exact PVCs and never mutate the other world;
- a foreign Service is refused before any controlled sibling or claim changes,
  for both real-game definitions, with finite collision status;
- a claim present only in another namespace, a local claim from another game,
  an incorrect UID, and an explicit cross-namespace reference are refused,
  with unchanged source claims and no new runtime resources;
- display-name canaries stay out of the real controller's generated status.

A non-retryable invalid spec returns a recorded Failed/InvalidSpec status rather
than a retry error; the explicit-namespace case asserts that behavior and the
absence of side effects. Bound-claim fixtures include PV names and capacity.
These are API-store unit checks, not native admission, garbage-collection,
credential-redaction or game-process lifecycle evidence.

## Outstanding exact-candidate acceptance

An owner-approved hosted PR-CI integration must run the shared operator/recovery
journey for both actual images, prove mixed namespace identity and credential
isolation, inspect actual listeners and filesystem writes, and attach verified
artifacts to exact platform/image/adapter/test versions. The existing Kind
workflow does not install this new adapter or build its game image. Updating
that workflow, harness and controller test catalog is outside this lane and
explicitly held. No such edits or local/real-cluster run were made.

Until these gates pass, #33 and the runtime acceptance portion of #34 remain
open. Fast neutrality evidence is ready for review; release certification is
not complete.

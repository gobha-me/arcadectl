# Game adapter contract

The normative extension boundary is the curated Go `game.Definition` in
`internal/platform/game`. Adapters are compiled, reviewed code; this is not a
runtime plugin loader or a stable external Go import path. The semantic contract
is versioned independently of the Kubernetes API, platform release, adapter
revision, game version, and immutable OCI digest.

## Version and compatibility

Each definition MUST declare `ContractMetadata`: contract major/minor and a
positive adapter revision. Current support is **1.0**. Omitted, unknown-major,
and newer-minor versions MUST fail before catalog admission, settings rendering,
or resource planning. A platform supporting major M, minor N can accept an
adapter requiring M, minor <= N. Another major requires an explicit migration;
there is no implicit fallback. Existing fixtures pin their required version,
so raising platform support does not silently upgrade them.

The contract version covers identity, endpoint roles, path manifests, schema and
renderer semantics, readiness, runtime identity, shutdown and backup/restore
capabilities. A new optional, constrained capability may increase the minor
version. Changing defaults, existing endpoint exposure, path identity, security,
renderer semantics, or data retention requires a major version and migration
review. A new required field is breaking. Changes to an adapter's definition,
schema, renderer, or certified image expectations MUST increment its revision.
Game patches and registry digest changes require fresh image evidence even when
the adapter revision stays unchanged. Version compatibility is necessary but
never sufficient for certification.

## Normative safety invariants

- Identity and endpoint/path names MUST be bounded DNS labels. Images MUST use
  a curated repository and registry-resolved lowercase SHA-256 digest at runtime.
- Endpoint roles are player, administrator, or internal. Only player endpoints
  may be published by the player Service or appear as container ports. A private
  readiness probe MUST invoke only the platform-fixed `/arcadectl/readiness`
  helper; adapters cannot select commands. Player TCP readiness uses a named
  player TCP endpoint. A successful private helper MUST be silent.
- Every persistent path MUST be clean, absolute, non-root, disjoint from other
  roots and the reserved `/arcadectl` tree. Configuration destinations MUST be
  static, disjoint files nested below those roots. Backup covers every declared
  root. Restore requires cold backup. PVCs remain ownerless and retained across
  ordinary lifecycle and decommission; exact local name/UID authority is
  required to reattach retained data.
- Settings schemas MUST describe bounded, non-secret objects without external
  references. Renderers receive an isolated settings buffer and may return only
  bytes for the exact declared target set. The platform bounds total output to
  64 KiB, verifies UTF-8, and pairs bytes with static paths. Rendering MUST be
  deterministic and MUST reject unsupported settings. A renderer is trusted
  compiled code, not a sandbox; its implementation is part of review.
- Runtime UID, GID, and filesystem group MUST be positive non-root Linux IDs.
  Workloads MUST drop all Linux capabilities, disable privilege escalation and
  service account tokens, and use runtime-default seccomp.
- Definitions MUST NOT express raw Kubernetes objects, container hooks, shell
  fragments, arbitrary commands, host paths, privileged contexts, inline
  credentials, or arbitrary secret destinations. Contract 1.0 has no game
  credential injection capability; games requiring one remain unsupported.
- `GracefulShutdown` is an evidence claim that the certified image handles the
  platform termination signal within its termination window; it is not a
  protocol/command hook. Cold backup waits for compute and writers to drain.
  A boolean does not prove save correctness. Stop/restart/update, verified backup,
  isolated restore and explicit destroy gates need exact-image lifecycle proof.

Definition validation, catalog/planner boundary tests, settings safety tests,
resource planner tests, and the core neutrality scan enforce these invariants.
Adapter certification adds reusable fast checks and separately attributable
isolated-cluster evidence; fast checks cannot certify actual game save behavior.
See the [certification kit](adapters/certification.md) for the executable runner,
machine-readable report, evidence trust boundary, and certification states.

## Adding a capability

First record a real game's requirements under `docs/adapters/`. Classify each
as existing data, existing capability, a missing typed capability, or explicitly
unsupported. Review command execution, credential reachability, endpoint
exposure, termination, data identity and ownership threats. Specify finite
values, validation, failure behavior and semantics for reference, synthetic and
new adapters. Implement and test generic platform behavior in a prior PR;
then consume it as adapter data. No game identifier branches belong in the core
lifecycle controller. Unsupported behavior MUST fail explicitly, with no raw
object or shell escape hatch.

The [second-game spike](adapters/seven-days-to-die-requirements.md) records the
current capability decisions. Its [experimental adapter](adapters/seven-days-to-die.md)
and [fast neutrality evidence](adapters/neutrality-proof.md) remain separate
from outstanding exact-image hosted lifecycle certification.

## Extension boundary review

The public product boundary is administrator intent through the authenticated
API. Adapter maintainers contribute reviewed definitions, renderers and image
helpers through source review, not API-supplied executable configuration.
`Definition.Validate` gates catalog/planner use; contract compatibility also gates
direct renderer entry. A future externally distributed adapter format needs its
own parsing, authenticity, compatibility, and threat review. This document does
not grant untrusted adapters execution authority or promise marketplace support.

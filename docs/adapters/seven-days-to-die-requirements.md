# Seven Days to Die requirements and capability decision

Status: requirements spike for #32, 2026-10-30. Proposed experimental adapter;
no game/image version is certified. Exact game version and runtime digest are
**unknown**: source/configuration examples were inspected, but no game payload
or resulting image was acquired or executed. No cluster was used.

## Evidence and limits

Reviewed immutable upstream sources:

- [Didstopia Dockerfile](https://github.com/Didstopia/7dtd-server/blob/7735933e36b2a4d43197c5119c47f3437f7976f7/Dockerfile)
  declares distinct game/runtime data directories and mixed player/admin ports.
- [Didstopia startup implementation](https://github.com/Didstopia/7dtd-server/blob/7735933e36b2a4d43197c5119c47f3437f7976f7/start_7dtd.sh)
  fetches Steam tooling and can update the game at startup. Its mutable payload
  is not made immutable by pinning the wrapper container.
- [Didstopia shutdown implementation](https://github.com/Didstopia/7dtd-server/blob/7735933e36b2a4d43197c5119c47f3437f7976f7/shutdown.sh)
  uses a local administrator connection for save/shutdown; it includes an
  unresolved signal-related warning. It is not graceful-save proof.
- [LinuxGSM configuration exemplar](https://github.com/GameServerManagers/Game-Server-Configs/blob/059656eb4f8cfc4002130674f4e0db2a539ef9b5/sdtd/serverconfig.xml)
  describes static XML properties for server identity, network policy, world
  selection and data directories. This maintained example is not evidence of
  the current Steam build's exact configuration semantics.
- The [official server page](https://7daystodie.wiki.gg/wiki/Server) documents a
  separate configuration file and service-interface shutdown. Its Windows
  example does not establish Linux signal handling.

These sources establish requirements to test. They do not establish a current
supported release, safe signal behavior, listeners, save completion or restore
compatibility. Certification must inspect the default configuration from the
actual acquired game payload and verify each assumption in hosted PR CI.

## Requirement classification

| Requirement | Classification | Decision / acceptance test |
| --- | --- | --- |
| Player TCP and UDP traffic, including adjacent UDP ports | Existing typed endpoint data | Separate bounded names for TCP/UDP on the same number; list required UDP ports explicitly. Confirm the exact list from candidate listeners and client reachability. No port ranges or raw Services. |
| Administrator web/telnet interfaces | Existing endpoint roles; remote administration unsupported | First fixture disables these interfaces in XML. No credentials are accepted. Do not publish private ports in Service/container ports, status or probe events. |
| XML configuration | Existing static configuration artifacts | Render one escaped XML file below retained data. User input cannot choose XML property names, paths, ports, command lines, credentials or arbitrary fragments. |
| Save and generated-world storage | Existing persistent-path manifests | One retained data root contains all writable game state; fixed XML redirects user data and saves below it. Confirm hidden state and home-directory writes in image review. Binaries remain immutable image content. |
| Readiness | Existing player TCP mode, provisional | A player-scoped TCP probe is expressible. It must be shown to correlate with usable world state. If insufficient, review an image-local fixed helper through the existing private-readiness contract; never add arbitrary probes. |
| Initial world generation | Existing readiness retry behavior | There is no liveness probe repeatedly killing a slow startup. Do not add startup commands or longer timeouts without measured need. Start with a fixed built-in world to avoid random generation assumptions. |
| Graceful stop/save | Image certification requirement; currently unsupported | Direct Linux signal/save semantics are unknown. Set no graceful-save claim. A safe image wrapper may need reviewed local protocol logic; do not put that protocol in the controller. Exact-candidate save/restart proof is mandatory before support. |
| Longer termination window | Unproven capability gap | No reviewed evidence establishes a duration exceeding the platform/Kubernetes default. Add no speculative timeout capability. If measurement proves a need, design a finite bounded duration separately, pin old defaults and test all fixtures before adapter use. |
| Updates | Existing digest selection, image acceptance gap | Bake a fixed, provenance-recorded Steam payload into an immutable image. Disable downloads, startup installers and background updaters. Do not expose an arbitrary Steam branch/tag or version policy before a curated digest catalog exists. |
| Cold backup and isolated restore | Existing all-path data/recovery contract | Test stable world identity and an actual recovered playable save through the shared checklist. A fixture declaration is not recovery evidence. Reject binaries or paths outside declared data from backup coverage claims. |
| Decommission/destroy | Existing retained ownership and explicit gates | Retain every path; exact PVC name/UID reattachment; verified-backup destruction under the separate identity. No special controller paths. |
| Passworded joins, remote admin, mods, arbitrary worlds/paths | Explicitly unsupported | Reject these settings. Contract 1.0 has no approved game-credential injection API; do not add an environment variable or generic Secret mount escape hatch. |

## Capability decision

No new core capability is proven necessary for the restricted fast-test fixture.
Contract 1.0 can represent its mixed endpoint topology, fixed XML artifact and
retained state. Executable generic requirements tests cover TCP/UDP sharing a
number, multiple explicit UDP endpoints, hidden administrator endpoints,
private readiness validation and static retained configuration paths.
Factorio and synthetic definitions keep their existing contract and revision.

This decision does not declare the full game supported. An immutable payload,
truthful readiness and graceful-save behavior are unresolved image requirements.
If they cannot be satisfied inside the reviewed image boundary, implementation
must stop at experimental contract data. A core lifecycle branch is not an
acceptable substitute. No contract minor bump is justified by unknown runtime
behavior. Any future duration or credential capability needs its own threat
review and prior independent platform change.

## Threat review

- **Command execution:** schema contains only bounded scalar data. Escape XML
  with a structured encoder; reject unknown keys, invalid Unicode/XML controls,
  trailing documents and path-like world names. Static image launch arguments
  and helper code receive source review. No pod/command hooks exist.
- **Administrator access:** disabling web/telnet avoids a passwordless listener
  assumption. Hiding a port in a Service is not a network firewall. Candidate
  CI must verify listeners directly. A future local helper must prove loopback
  binding, silence, bounded I/O and strict command vocabulary before use.
- **Credentials:** the restricted fixture has no credentials. Never synthesize
  passwords in configuration or accept user-supplied credential fields. External
  repository backup credentials retain their existing separate worker boundary.
- **Ownership:** only the declared data root is writable durable state. Image
  installers must not mutate game binaries on a PVC. Exact path/claim identity
  remains enforced across stop, update, backup, restore and reattachment.
- **Termination:** absence of a process is not proof that a save completed.
  SIGTERM handling and the last committed marker must be demonstrated against
  real game bytes. Backups of an unclean shutdown cannot be called certified.
- **Supply chain:** wrapper digest, game build/depot provenance, payload checksum,
  image architecture and final digest must all be recorded. No runtime network
  fetch can change the executable. Game redistribution/license review is still
  required before an image is published.

## Deferred hosted proof

The current production catalog and Kind harness do not install this second
game. Those integration files are outside this lane's ownership; CI workflows
and build scripts are explicitly held. Record the integration need in REPORT.md;
make no such edits here. After owner-approved integration, PR CI must use an
isolated disposable cluster and the exact candidate SHA/digest for the full
shared journey. Never apply this fixture to a real cluster.

# Seven Days to Die experimental adapter

This adapter is **experimental contract data only**. It is not installed by the
production catalog, no runtime image is published by this change, and no exact
candidate has passed the hosted lifecycle journey. The game version, Steam
build/depot manifests and final image digest are **unknown**. They were checked
by reviewing the [requirements spike](seven-days-to-die-requirements.md) sources;
no game payload/image was acquired or executed. Do not use a fabricated digest
or a mutable startup-downloading wrapper as a substitute.

## Restricted configuration

`internal/games/sevendaystodie.Definition` uses contract 1.0, revision 1. The
intended image repository is `ghcr.io/gobha-me/arcadectl-sevendaystodie`; its
existence or availability is not asserted. The version/tag policy is omitted
until a reviewed immutable image release exists. A caller must resolve and
verify the candidate image digest from that repository before planning runtime.

The bounded settings are `name` (required, at most 80 Unicode characters),
`description` (at most 200), and `maxPlayers` (1–16, default 8). Rendering rejects
unknown/case-aliased/duplicate fields, nulls, trailing documents, invalid UTF-8,
XML controls and invalid ranges. It uses a structured XML encoder, so quotes,
ampersands and markup in display text cannot create new properties. Rejected
settings do not appear in renderer errors or certification reports.

One static artifact is materialized at
`/srv/sevendays/config/serverconfig.xml` below the retained `/srv/sevendays`
root. User data and saves point to fixed children of that root; the built-in
world and save name are fixed rather than user-controlled filesystem selectors.
Game binaries belong in the immutable image. Passwords, remote administration,
mods, arbitrary XML, path overrides, startup arguments and public browser
listing are unsupported settings.

The fixture declares player TCP/UDP 26900 and UDP 26901/26902 from the reviewed
upstream image recipe, with web/console endpoints 8080/8081 marked admin-only.
The XML disables both administration interfaces. Only player endpoints enter
Service/container ports. These declarations are requirements to verify against
the actual candidate, not a claim about current release listeners. If another
port is needed, update reviewed adapter data and revision with evidence; do not
open ranges. TCP readiness is provisional until PR CI demonstrates usable
world state at readiness.

Cold-backup/restore capability flags select the existing generic data-operation
plans. They are not proof that a stopped game has committed a recoverable save.
`GracefulShutdown` is false because Linux save-on-termination is unverified.
This fixture MUST remain outside the production catalog until the real image
proves graceful stop, actual save recovery and every shared lifecycle gate.
The first candidate may need a reviewed image-local supervisor; no shell or
administrator-protocol hook is added to the platform.

## Fast checks

```sh
go test -race -p 2 ./internal/games/sevendaystodie ./internal/games/conformance ./internal/games/certify
```

The game-specific tests run the shared conformance runner and independently
parse rendered XML, assert fixed paths/network/admin policy, exercise hostile
settings and seeded fuzz cases, and ensure the production catalog excludes the
fixture. All image digests and CI evidence in unit tests are explicitly synthetic
fixtures; they are never release evidence.

The shared report command accepts `--adapter seven-days-to-die`. Use only an
actually acquired digest and verified version metadata as described in
[the certification kit](certification.md). With no lifecycle evidence it can
emit only experimental/rejected results. No game process or cluster is started
by this command.

## Remaining acceptance gates

1. Build/license-review an offline immutable image with game build/depot
   provenance, payload checksum, runtime UID/GID/FSGroup and final registry
   digest. See [the image acceptance record](../../images/sevendaystodie/README.md).
2. Validate every XML property and listener against that exact game's shipped
   configuration and runtime. Prove that disabled admin interfaces are absent,
   the player probe means usable game state, and no state escapes retained data.
3. Prove real save-on-stop and restart/update stability; independently verify
   cold backup and isolated restore of the same world identity; test foreign
   resource refusal, redaction, decommission/reattach and explicit destroy gates.
4. Integrate this fixture into an isolated hosted PR-CI controller/catalog and
   lifecycle harness under the owning lane. Current workflows/harnesses exercise
   only the existing adapters; this change does not claim they test this game.
5. Attach verified exact-SHA/digest lifecycle artifacts to a certification report.
   Enable production support only through a separate reviewed promotion.

No local Kind or real-cluster run is authorized for this work. Missing workflow,
controller test-catalog or harness integration is recorded in REPORT.md, not
patched across ownership boundaries.
